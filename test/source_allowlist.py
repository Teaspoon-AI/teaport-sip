#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""SIP requests only from the trunk's addresses.

The gateway answers SIP from any address unless told otherwise. `sip_source_filter =
enforce` drops every request whose packet source is not on the allowlist (the registrar's
resolved addresses, all SRV targets, plus `sip_source_allow`) before any pjsip module
but the allowlist sees it: no response, no transaction, no dialog, no call slot or media
socket, no INVITE-screen refusal, no line in pjsua's message trace. `log` accepts
everything and logs each source not on the list; `off` does not look at requests.

Every address is a 127.33.x.x loopback address (Linux answers for all of 127/8), so one
host can be the trunk and a stranger at once: the source of a datagram is whichever of
them its socket is bound to.

  1. enforce, static list (127.33.0.2 and 127.33.1.0/24; port 5089, log_level 5, so
     pjsua's trace would show any request that got past the filter). From 127.33.0.3:
     INVITE, REFER, SUBSCRIBE, MESSAGE, OPTIONS, a BYE with a To-tag, an OPTIONS whose Via
     claims an allowed sent-by, an INVITE whose Via has maddr= a listener, and a CRLF
     keep-alive. Nothing may come back to the source or reach any listener; the
     gateway's count of pjsip transactions and of open file descriptors (a call that
     pjsua sets up opens an RTP and an RTCP socket) must not move; no Call-ID or user
     part of these requests may appear in the log, only `[acl] <METHOD> from
     127.33.0.3:<port>: ... dropped` lines. Then the controls: the same requests from
     127.33.0.2 and 127.33.1.77 are answered (INVITE rings, MESSAGE 403, OPTIONS 200,
     REFER/SUBSCRIBE 403, BYE 481, the maddr INVITE's answer goes to its source),
     transactions and descriptors do move, and their Call-IDs are in the trace. While that call rings, an INVITE from the stranger still gets
     nothing (not the INVITE screen's 486).
  2. log (port 5090, log_level 3): the stranger's requests are answered exactly as
     before (INVITE rings, 403, 200; an INVITE with a Via maddr at its source, never at the
     maddr), and each method gets one `NOT on the allowlist; accepted` line with the source address and port and nothing the sender wrote;
     repeats are counted. 40 sources in a burst: at most 5 lines a second, and the rest
     are summed up in the summary line the gateway writes at shutdown.
  3. off (port 5091): no filter (a stranger's OPTIONS gets 200, a Via maddr is
     ignored all the same), no `[acl]` line but the one that says so.
  4. enforce with a registrar (127.33.8.x, port 5089): an in-process DNS stub publishes
     _sip._udp.trunk.test with three targets (a, b via a CNAME, c), all registrars, and
     fails its first 4 s. Before the name resolves, even a's OPTIONS is dropped. Once it
     does, OPTIONS from a (registered there), b and c are all answered and from any other
     address dropped. DNS then fails for long enough that every cached answer has
     expired, and so has the learned-address lifetime (TEAPORT_SIP_TEST_ACL_TTL_MS=4000):
     b and c are still answered (a failed lookup never shrinks the list). DNS comes back
     without c: c's requests are dropped from the next successful lookup on, a and b are
     still answered, and registration stayed with a.

Every gateway must exit 0 on SIGTERM with no sanitizer report. On main (no filter) 1
fails: every request is answered, and the maddr INVITE's answer reaches its listener.
About 90 s.

  python3 test/source_allowlist.py [-b build/teaport-sip] [-k ROUND[,ROUND]] [--keep]

Never touches :5060 or a live config: it writes its own confs. Stdlib only.
"""
import argparse
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Checks  # noqa: E402
from registrar_failover import DnsStub, Node  # noqa: E402
from ring_before_answer import h, parse, rand_token, status  # noqa: E402

LIVE_PORT = 5060
ALLOWED = "127.33.0.2"         # sip_source_allow: one address
ALLOWED_NET = "127.33.1.0/24"  # sip_source_allow: a network
IN_NET = "127.33.1.77"
STRANGER = "127.33.0.3"
MADDR = "127.33.0.77"          # where a Via maddr points
# The parts of a request the sender chose; none may appear in an [acl] line, and in
# enforce mode none of a dropped request's may appear anywhere in the log.
FROM_USER, TO_USER, CONTACT_USER = "fromuser-acl33", "touser-acl33", "contactuser-acl33"
WAIT = 2.0  # long enough for any answer: a stateful one (100 Trying) is immediate


class Probe:
    """A UDP socket on one source address."""

    def __init__(self, ip, port=0):
        self.ip = ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, port))
        self.port = self.sock.getsockname()[1]

    def send(self, data, target):
        self.sock.sendto(data if isinstance(data, bytes) else data.encode(), target)

    def recv_all(self, timeout):
        """Every datagram that arrives within `timeout`: (first line, headers)."""
        out, deadline = [], time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return out
            r, _, _ = select.select([self.sock], [], [], left)
            if r:
                m = parse(self.sock.recv(65535))
                out.append((m[0], m[1]))

    def close(self):
        self.sock.close()


def request(method, probe, target, cid, to_tag=None, via=None, extra="", body="",
            ctype="application/sdp", cseq=1, branch=None):
    """A request from `probe`; `via` replaces the top Via's value."""
    ruri = f"sip:{TO_USER}@{target[0]}:{target[1]}"
    via = via or f"SIP/2.0/UDP {probe.ip}:{probe.port};branch=z9hG4bK{branch or rand_token()};rport"
    lines = [f"{method} {ruri} SIP/2.0", f"Via: {via}", "Max-Forwards: 70",
             f"From: <sip:{FROM_USER}@{probe.ip}:{probe.port}>;tag={rand_token(8)}",
             f"To: <{ruri}>" + (f";tag={to_tag}" if to_tag else ""),
             f"Call-ID: {cid}", f"CSeq: {cseq} {method}",
             f"Contact: <sip:{CONTACT_USER}@{probe.ip}:{probe.port}>"]
    text = "\r\n".join(lines) + "\r\n" + extra
    if body:
        text += f"Content-Type: {ctype}\r\n"
    return text + f"Content-Length: {len(body)}\r\n\r\n{body}"


def sdp(ip):
    return ("v=0\r\no=- 3333 1 IN IP4 {0}\r\ns=acl\r\nc=IN IP4 {0}\r\nt=0 0\r\n"
            "m=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").format(ip)


def kinds(probe, target, listen):
    """The requests a stranger could send: name -> (Call-ID, text). `listen` is a
    Probe-like socket that a REFER/SUBSCRIBE/maddr points at."""
    out = {}

    def cid(name):
        return f"{name}-{rand_token(12)}@acl33"

    c = cid("invite")
    out["INVITE"] = (c, request("INVITE", probe, target, c, body=sdp(probe.ip)))
    c = cid("refer")
    out["REFER"] = (c, request("REFER", probe, target, c,
                               extra=f"Refer-To: <sip:target-acl33@{listen.ip}:{listen.port}>\r\n"))
    c = cid("subscribe")
    out["SUBSCRIBE"] = (c, request("SUBSCRIBE", probe, target, c,
                                   extra="Event: presence\r\nExpires: 60\r\n"
                                         "Accept: application/pidf+xml\r\n"))
    c = cid("message")
    out["MESSAGE"] = (c, request("MESSAGE", probe, target, c, body="hello", ctype="text/plain"))
    c = cid("options")
    out["OPTIONS"] = (c, request("OPTIONS", probe, target, c, extra="Accept: application/sdp\r\n"))
    c = cid("bye")
    out["BYE"] = (c, request("BYE", probe, target, c, to_tag=rand_token(8)))
    return out


class Gateway:
    def __init__(self, binary, work, name, conf, env_extra=None):
        for k in ("sip_port", "bind_addr"):
            assert k in conf
        if int(conf["sip_port"]) == LIVE_PORT or not str(conf["bind_addr"]).startswith("127."):
            raise RuntimeError("refusing to start a gateway on :5060 or off loopback")
        self.dir = os.path.join(work, name)
        os.makedirs(self.dir)
        self.logpath = os.path.join(self.dir, "gateway.log")
        path = os.path.join(self.dir, "gw.conf")
        with open(path, "w") as f:
            for k, v in conf.items():
                f.write(f"{k} = {v}\n")
        env = dict(os.environ)
        env.update(env_extra or {})
        opts = env.get("ASAN_OPTIONS", "halt_on_error=1:detect_leaks=0")
        if "log_path=" not in opts:
            opts += ":log_path=" + os.path.join(self.dir, "asan")
        env["ASAN_OPTIONS"] = opts
        self.log = open(self.logpath, "w")
        self.proc = subprocess.Popen([binary, path], stdout=self.log, stderr=subprocess.STDOUT,
                                     env=env)
        self.target = (conf["bind_addr"], int(conf["sip_port"]))
        self.ready = self.wait_log("[gw] ready", 15)

    def text(self):
        with open(self.logpath, errors="replace") as fh:
            return fh.read()

    def lines(self, tag):
        return [ln for ln in self.text().splitlines() if ln.startswith(tag)]

    def wait_log(self, needle, timeout, pred=None):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            t = self.text()
            if (pred(t) if pred else needle in t):
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def fds(self):
        try:
            return len(os.listdir(f"/proc/{self.proc.pid}/fd"))
        except OSError:
            return -1

    def tsx(self):
        return self.text().count("Transaction created for")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            rc = None
        self.log.close()
        san = ""
        for f in sorted(os.listdir(self.dir)):
            if f.startswith("asan"):
                with open(os.path.join(self.dir, f), errors="replace") as fh:
                    m = re.search(r"AddressSanitizer: [\w-]+", fh.read())
                san = m.group(0) if m else f
        return rc, san


def udp5060_bound():
    """Whether anything listens on UDP :5060 here (port 5060 = 0x13C4 in /proc)."""
    for f in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(f) as fh:
                for ln in fh.readlines()[1:]:
                    if ln.split()[1].endswith(":13C4"):
                        return True
        except OSError:
            pass
    return False


def finish(gw, check, label):
    rc, san = gw.stop()
    check(f"{label}: SIGTERM exits 0", rc == 0, f"exit {rc}")
    check(f"{label}: no sanitizer report", san == "", san)


def base_conf(port, bind="127.0.0.1", **kw):
    conf = {"bind_addr": bind, "sip_port": port, "id_uri": f"sip:svc@{bind}:{port}",
            "register": "false", "uds_path": "", "auto_answer": "false", "aec": "false",
            "log_level": 3, "app_log_level": 3}
    conf.update(kw)
    return conf


def acl_lines_for(gw, ip):
    return [ln for ln in gw.lines("[acl]") if f" from {ip}:" in ln]


def no_user_parts(lines):
    return not any(u in ln for ln in lines for u in (FROM_USER, TO_USER, CONTACT_USER))


def cancel(probe, target, invite_text):
    """CANCEL a ringing INVITE (its first lines, with CANCEL) and ACK the 487."""
    head = invite_text.split("\r\n\r\n", 1)[0].split("\r\n")
    keep = [ln for ln in head[1:] if not ln.lower().startswith(("content-", "contact"))]
    keep = [re.sub(r"^CSeq: (\d+) INVITE", r"CSeq: \1 CANCEL", ln) for ln in keep]
    probe.send("\r\n".join([head[0].replace("INVITE", "CANCEL", 1)] + keep)
               + "\r\nContent-Length: 0\r\n\r\n", target)
    got = probe.recv_all(1.0)
    fin = [m for m in got if "INVITE" in h(m[1], "cseq") and (status_of(m) or 0) >= 300]
    if fin:
        ack = [head[0].replace("INVITE", "ACK", 1)]
        for ln in head[1:]:
            low = ln.lower()
            if low.startswith(("content-", "contact")):
                continue
            if low.startswith("to:"):
                ln = "To: " + h(fin[0][1], "to")
            ln = re.sub(r"^CSeq: (\d+) INVITE", r"CSeq: \1 ACK", ln)
            ack.append(ln)
        probe.send("\r\n".join(ack) + "\r\nContent-Length: 0\r\n\r\n", target)
    return got


def status_of(m):
    return status((m[0], m[1], ""))


# ---------------------------------------------------------------------------
# 1. enforce, static list
# ---------------------------------------------------------------------------

def enforce_round(binary, work, check):
    label = "enforce"
    gw = Gateway(binary, work, "enforce", base_conf(
        5089, sip_source_filter="enforce", sip_source_allow=f"{ALLOWED}, {ALLOWED_NET}",
        uds_path=os.path.join(work, "enforce.sock"), log_level=5, app_log_level=5))
    if not check(f"{label}: gateway up", gw.ready, gw.text()[-600:]):
        gw.stop()
        return
    t = gw.text()
    check(f"{label}: startup line states the mode",
          "[acl] source filter ENFORCE" in t)
    check(f"{label}: startup line states the allowlist",
          f"[acl] allowlist: {ALLOWED} (sip_source_allow), {ALLOWED_NET} (sip_source_allow)" in t,
          [ln for ln in t.splitlines() if ln.startswith("[acl]")])
    time.sleep(0.3)
    tsx0, fd0 = gw.tsx(), gw.fds()

    # --- the stranger: nothing comes back, nothing is kept -------------------------
    stranger = Probe(STRANGER)
    target_l = Probe("127.33.0.78")          # Refer-To / Contact target
    maddr_l = Probe(MADDR)                   # where the maddr INVITE's answer would go
    spoof_l = Probe(ALLOWED)                 # the allowed address a Via claims
    probes = kinds(stranger, gw.target, target_l)
    cids = {k: v[0] for k, v in probes.items()}
    for name, (_, text) in probes.items():
        if name == "BYE":
            time.sleep(1.05)  # the sixth method of a burst would be over 5 lines a second
        stranger.send(text, gw.target)
    c = f"spoof-{rand_token(12)}@acl33"
    cids["OPTIONS (Via sent-by claims an allowed address)"] = c
    stranger.send(request("OPTIONS", stranger, gw.target, c,
                          via=f"SIP/2.0/UDP {ALLOWED}:{spoof_l.port};branch=z9hG4bK{rand_token()}"),
                  gw.target)
    c = f"maddr-{rand_token(12)}@acl33"
    cids["INVITE (Via maddr)"] = c
    stranger.send(request("INVITE", stranger, gw.target, c, body=sdp(STRANGER),
                          via=f"SIP/2.0/UDP {STRANGER}:{maddr_l.port};"
                              f"branch=z9hG4bK{rand_token()};maddr={MADDR}"), gw.target)
    stranger.send(b"\r\n\r\n", gw.target)    # CRLF keep-alive
    got = stranger.recv_all(WAIT)
    check(f"{label}: a stranger's INVITE, REFER, SUBSCRIBE, MESSAGE, OPTIONS, BYE, spoofed-Via "
          "OPTIONS, maddr INVITE and keep-alive get no answer at all",
          not got, [m[0] for m in got])
    for name, sock in (("the Refer-To/Contact target", target_l),
                       ("the Via maddr address", maddr_l),
                       ("the allowed address the Via claimed", spoof_l)):
        stray = sock.recv_all(0.2)
        check(f"{label}: nothing reaches {name}", not stray, [m[0] for m in stray])
    check(f"{label}: no pjsip transaction for any of them", gw.tsx() == tsx0,
          f"{tsx0} -> {gw.tsx()}")
    check(f"{label}: no socket opened for any of them", gw.fds() == fd0, f"{fd0} -> {gw.fds()}")
    t = gw.text()
    leaked = [k for k, c in cids.items() if c in t]
    check(f"{label}: none of their Call-IDs reaches the log (not even pjsua's level-5 trace)",
          not leaked, leaked)
    check(f"{label}: nothing the stranger wrote (From/To/Contact users) is in the log",
          no_user_parts(t.splitlines()))
    check(f"{label}: no INVITE-screen or transfer refusal was made",
          "[call] refusing" not in t and "[xfer]" not in t)
    acl = acl_lines_for(gw, STRANGER)
    for m in ("INVITE", "REFER", "SUBSCRIBE", "MESSAGE", "OPTIONS", "BYE"):
        check(f"{label}: one '[acl] {m} from {STRANGER}:<port> ... dropped' line",
              sum(1 for ln in acl if ln.startswith(f"[acl] {m} from {STRANGER}:{stranger.port}: "
                                                    "not on the allowlist; dropped")) == 1, acl)
    check(f"{label}: the repeated (address, method) pairs got no second line",
          len(acl) == 6, acl)

    # --- the controls: the same requests from allowed addresses ---------------------
    allowed = Probe(ALLOWED)
    in_net = Probe(IN_NET)
    ok_target = Probe("127.33.0.79")
    ok_maddr = Probe(MADDR)
    a = kinds(allowed, gw.target, ok_target)
    inv_text = a["INVITE"][1]
    allowed.send(inv_text, gw.target)
    ring = allowed.recv_all(1.0)
    check(f"{label}: control: an allowed address's INVITE rings",
          any(status_of(m) == 180 for m in ring), [m[0] for m in ring])
    check(f"{label}: control: that call's media opened sockets", gw.fds() >= fd0 + 2,
          f"{fd0} -> {gw.fds()}")
    # While it rings, a stranger's INVITE still gets nothing (no 486 from the screen).
    c = f"busy-{rand_token(12)}@acl33"
    stranger.send(request("INVITE", stranger, gw.target, c, body=sdp(STRANGER)), gw.target)
    got = stranger.recv_all(WAIT)
    check(f"{label}: while a call rings, a stranger's INVITE gets nothing (no 486)",
          not got, [m[0] for m in got])
    check(f"{label}: ...and its Call-ID is not in the log", c not in gw.text())
    expect = {"REFER": 403, "SUBSCRIBE": 403, "MESSAGE": 403, "OPTIONS": 200, "BYE": 481}
    for name, want in expect.items():
        src = in_net if name in ("OPTIONS", "MESSAGE") else allowed
        k = kinds(src, gw.target, ok_target)[name]
        src.send(k[1], gw.target)
        got = src.recv_all(1.0)
        codes = [status_of(m) for m in got if h(m[1], "call-id") == k[0]]
        check(f"{label}: control: {name} from {src.ip} answered {want}", want in codes, codes)
    # A request from an allowed address (as anyone can forge over UDP) whose Via maddr
    # names somewhere else (at the sent-by port, which is the listener's): accepted, but its
    # answers go to the packet's source (rport), never to the maddr.
    c = f"maddr-ok-{rand_token(12)}@acl33"
    allowed.send(request("INVITE", allowed, gw.target, c, body=sdp(ALLOWED),
                         via=f"SIP/2.0/UDP {ALLOWED}:{ok_maddr.port};"
                             f"branch=z9hG4bK{rand_token()};rport;maddr={MADDR}"), gw.target)
    got = ok_maddr.recv_all(1.0)
    check(f"{label}: an allowed (forgeable) source's INVITE with Via maddr: nothing reaches the "
          "maddr address", not got, [m[0] for m in got])
    back = [m for m in allowed.recv_all(0.3) if h(m[1], "call-id") == c]
    check(f"{label}: ...its answer goes to the packet's source instead (486: a call rings)",
          any(status_of(m) == 486 for m in back), [m[0] for m in back])
    check(f"{label}: ...and the answer's Via no longer carries the maddr",
          back and "maddr" not in h(back[0][1], "via"), back and h(back[0][1], "via"))
    check(f"{label}: ...and the [acl] line says the maddr was ignored",
          any(ln.startswith(f"[acl] INVITE from {ALLOWED}:{allowed.port}: on the allowlist "
                            f"(sip_source_allow {ALLOWED}); its Via maddr is ignored")
              for ln in gw.lines("[acl]")), acl_lines_for(gw, ALLOWED))
    check(f"{label}: control: their requests made pjsip transactions", gw.tsx() > tsx0,
          f"{tsx0} -> {gw.tsx()}")
    t = gw.text()
    check(f"{label}: control: their Call-IDs are in the trace", a["INVITE"][0] in t)
    acl_ok = acl_lines_for(gw, ALLOWED) + acl_lines_for(gw, IN_NET)
    check(f"{label}: '[acl] INVITE from {ALLOWED}:<port>: on the allowlist (sip_source_allow "
          f"{ALLOWED})'",
          any(ln.startswith(f"[acl] INVITE from {ALLOWED}:{allowed.port}: on the allowlist "
                            f"(sip_source_allow {ALLOWED})") for ln in acl_ok), acl_ok)
    check(f"{label}: '[acl] OPTIONS from {IN_NET}:<port>: on the allowlist (sip_source_allow "
          f"{ALLOWED_NET})'",
          any(ln.startswith(f"[acl] OPTIONS from {IN_NET}:{in_net.port}: on the allowlist "
                            f"(sip_source_allow {ALLOWED_NET})") for ln in acl_ok), acl_ok)
    check(f"{label}: no [acl] line carries a user part", no_user_parts(gw.lines("[acl]")))
    cancel(allowed, gw.target, inv_text)
    for p in (stranger, target_l, maddr_l, spoof_l, allowed, in_net, ok_target, ok_maddr):
        p.close()
    finish(gw, check, label)


# ---------------------------------------------------------------------------
# 2. log mode
# ---------------------------------------------------------------------------

def maddr_checks(check, label, cid, probe, maddr_l):
    """A request `cid` of `probe` whose Via names `maddr_l` was answered to `probe` alone."""
    got = maddr_l.recv_all(1.0)
    check(f"{label}: a request with Via maddr: nothing reaches the maddr address", not got,
          [m[0] for m in got])
    back = [m for m in probe.recv_all(0.3) if h(m[1], "call-id") == cid]
    check(f"{label}: ...it is answered to its source, without the maddr",
          bool(back) and not any("maddr" in h(m[1], "via") for m in back), [m[0] for m in back])


def log_round(binary, work, check):
    label = "log"
    gw = Gateway(binary, work, "log", base_conf(
        5090, sip_source_allow=ALLOWED, uds_path=os.path.join(work, "log.sock")))
    # No sip_source_filter line: log is the default.
    if not check(f"{label}: gateway up (sip_source_filter unset)", gw.ready, gw.text()[-600:]):
        gw.stop()
        return
    check(f"{label}: the default is log, and the startup line says it is not enforced",
          "[acl] source filter LOG, NOT ENFORCED" in gw.text())
    stranger = Probe(STRANGER)
    target_l = Probe("127.33.0.78")
    p = kinds(stranger, gw.target, target_l)
    expect = {"INVITE": 180, "REFER": 403, "SUBSCRIBE": 403, "MESSAGE": 403, "OPTIONS": 200}
    for name, want in expect.items():
        stranger.send(p[name][1], gw.target)
        got = stranger.recv_all(1.0)
        codes = [status_of(m) for m in got if h(m[1], "call-id") == p[name][0]]
        check(f"{label}: a stranger's {name} is answered as before ({want})", want in codes, codes)
        if name == "INVITE":
            cancel(stranger, gw.target, p[name][1])
    # Via maddr in log mode: cleared, as in the enforce round.
    maddr_l = Probe(MADDR)
    c = f"maddr-log-{rand_token(12)}@acl33"
    mtext = request("INVITE", stranger, gw.target, c, body=sdp(STRANGER),
                    via=f"SIP/2.0/UDP {STRANGER}:{maddr_l.port};branch=z9hG4bK{rand_token()};"
                        f"rport;maddr={MADDR}")
    stranger.send(mtext, gw.target)
    maddr_checks(check, label, c, stranger, maddr_l)
    cancel(stranger, gw.target, mtext)
    maddr_l.close()
    check(f"{label}: ...and the [acl] line says the maddr was ignored",
          any(ln.startswith(f"[acl] INVITE from {STRANGER}:{stranger.port}: NOT on the allowlist; "
                            "accepted (sip_source_filter = log); its Via maddr is ignored")
              for ln in gw.lines("[acl]")), acl_lines_for(gw, STRANGER))
    acl = acl_lines_for(gw, STRANGER)
    for m in expect:
        check(f"{label}: '[acl] {m} from {STRANGER}:<port>: NOT on the allowlist; accepted'",
              any(ln.startswith(f"[acl] {m} from {STRANGER}:{stranger.port}: NOT on the "
                                "allowlist; accepted (sip_source_filter = log)") for ln in acl),
              acl)
    allowed = Probe(ALLOWED)
    k = kinds(allowed, gw.target, target_l)["OPTIONS"]
    allowed.send(k[1], gw.target)
    allowed.recv_all(0.5)
    check(f"{label}: an allowed address gets an 'on the allowlist' line",
          any(f"[acl] OPTIONS from {ALLOWED}:{allowed.port}: on the allowlist" in ln
              for ln in gw.lines("[acl]")))
    before = len(gw.lines("[acl]"))
    stranger.send(kinds(stranger, gw.target, target_l)["OPTIONS"][1], gw.target)
    stranger.recv_all(0.5)
    check(f"{label}: a repeat of a logged (address, method) gets no line",
          len(gw.lines("[acl]")) == before)
    # 40 sources in a burst.
    time.sleep(1.1)
    burst = [Probe(f"127.33.3.{i}") for i in range(1, 41)]
    for b in burst:
        b.send(kinds(b, gw.target, target_l)["OPTIONS"][1], gw.target)
    for b in burst:
        b.recv_all(0.05)
    time.sleep(0.5)
    own = [ln for ln in gw.lines("[acl]") if ln.startswith("[acl] OPTIONS from 127.33.3.")]
    check(f"{label}: a burst of 40 new sources: at most 5 lines a second", 1 <= len(own) <= 10,
          len(own))
    check(f"{label}: no [acl] line carries anything the senders wrote",
          no_user_parts(gw.lines("[acl]")))
    for x in [stranger, target_l, allowed] + burst:
        x.close()
    finish(gw, check, label)
    summ = [ln for ln in gw.lines("[acl] ...and")]
    # The stranger's second OPTIONS, and the burst's sources without a line. (Its requests with
    # a maddr have lines of their own.)
    want = 1 + 40 - len(own)
    m = re.search(r"\.\.\.and (\d+) more requests from (\d+) address", summ[-1]) if summ else None
    check(f"{label}: the rest are summed up at shutdown ({want} requests)",
          bool(m) and int(m.group(1)) == want and "before the gateway stopped" in summ[-1]
          and "accepted (log mode)" in summ[-1], summ)
    nol = re.search(r"; (\d+) address(es)? had no line of (its|their) own: 127\.33\.3\.", summ[-1]) \
        if summ else None
    check(f"{label}: ...naming the {40 - len(own)} burst addresses that had no line of their own",
          bool(nol) and int(nol.group(1)) == 40 - len(own), summ)


# ---------------------------------------------------------------------------
# 2b. one noisy source cannot starve another address's first line
# ---------------------------------------------------------------------------

def budget_round(binary, work, check):
    label = "budget"
    gw = Gateway(binary, work, "budget", base_conf(
        5087, sip_source_filter="enforce", sip_source_allow=ALLOWED,
        uds_path=os.path.join(work, "budget.sock")))
    if not check(f"{label}: gateway up", gw.ready, gw.text()[-600:]):
        gw.stop()
        return
    noisy = Probe("127.33.4.1")
    provider = Probe("127.33.4.9")
    inv = request("INVITE", provider, gw.target, f"prov-{rand_token(10)}@acl33",
                  body=sdp(provider.ip))
    t0, sent, sent_inv = time.monotonic(), 0, False
    while time.monotonic() - t0 < 5.0:
        # A new method name every request, ~200 a second: a new (address, method) each time.
        noisy.send(request("X" + rand_token(8).upper(), noisy, gw.target, rand_token(10)),
                   gw.target)
        sent += 1
        if not sent_inv and time.monotonic() - t0 > 2.3:
            provider.send(inv, gw.target)  # once: no retransmission to fall back on
            sent_inv = True
        time.sleep(0.005)
    time.sleep(0.3)
    mine = acl_lines_for(gw, "127.33.4.9")
    check(f"{label}: one source inventing a method name per request ({sent} in 5 s) does not "
          "starve a new address's first line: the provider's single INVITE has its own line",
          any(ln.startswith(f"[acl] INVITE from 127.33.4.9:{provider.port}: not on the "
                            "allowlist; dropped") for ln in mine), mine)
    loud = acl_lines_for(gw, "127.33.4.1")
    check(f"{label}: the noisy source got at most 3 lines for its invented methods",
          1 <= len(loud) <= 3, loud)
    # Many new addresses with a standard method (OPTIONS from 120 sources, faster than the
    # 5 first lines a second): another provider address's single INVITE in the middle of
    # it either gets its line or is named first among those that had none.
    time.sleep(1.1)
    crowd = [Probe(f"127.33.5.{i}") for i in range(1, 121)]
    provider2 = Probe("127.33.4.10")
    inv2 = request("INVITE", provider2, gw.target, f"prov2-{rand_token(10)}@acl33",
                   body=sdp(provider2.ip))
    for i, c in enumerate(crowd):
        c.send(request("OPTIONS", c, gw.target, rand_token(10)), gw.target)
        if i == 60:
            provider2.send(inv2, gw.target)
        time.sleep(0.004)
    time.sleep(0.3)
    own2 = [ln for ln in acl_lines_for(gw, "127.33.4.10") if ln.startswith("[acl] INVITE")]
    for c in crowd + [noisy, provider, provider2]:
        c.close()
    finish(gw, check, label)
    summ = gw.lines("[acl] ...and")
    check(f"{label}: the summary names the noisy source as the busiest, with its count and "
          "the verdict",
          bool(summ) and re.search(r"dropped .*busiest: 127\.33\.4\.1 x\d+", summ[-1]) is not None,
          summ)
    named = bool(summ) and re.search(r"had no line of (its|their) own: 127\.33\.4\.10 x1 "
                                     r"\(INVITE\)", summ[-1]) is not None
    check(f"{label}: a flood of new addresses: the second provider's INVITE has its own line, "
          "or is named first among the addresses that had none",
          bool(own2) or named, (own2, summ[-1:] if summ else None))


# ---------------------------------------------------------------------------
# 2c. enforce on a registrar that can only resolve A records: warned at startup
# ---------------------------------------------------------------------------

def aonly_round(binary, work, check):
    label = "a-only"
    for name, extra, why in (
            ("ip", {"registrar_uri": "sip:127.33.9.2:5181"}, "registrar_uri is an IP address"),
            ("port", {"registrar_uri": "sip:trunk.test:5181", "nameserver": "127.33.9.1:15355"},
             "registrar_uri has an explicit port"),
            ("none", {"registrar_uri": "sip:trunk.test", "nameserver": "none"},
             "nameserver = none"),
            ("static", {"registrar_uri": "sip:127.33.9.2:5181", "sip_source_allow": ALLOWED},
             None)):
        conf = base_conf(5088, register="true", realm="*", username="gw", password="harness33",
                         sip_source_filter="enforce",
                         uds_path=os.path.join(work, f"aonly-{name}.sock"), **extra)
        gw = Gateway(binary, work, f"aonly-{name}", conf)
        warn = [ln for ln in gw.lines("[acl] WARNING: enforce")]
        if why:
            check(f"{label}: {why}, no sip_source_allow: a startup warning says so",
                  gw.ready and len(warn) == 1 and why in warn[0], warn)
        else:
            check(f"{label}: with sip_source_allow entries: no warning", gw.ready and not warn,
                  warn)
        finish(gw, check, f"{label} ({name})")


# ---------------------------------------------------------------------------
# 3. off
# ---------------------------------------------------------------------------

def off_round(binary, work, check):
    label = "off"
    gw = Gateway(binary, work, "off", base_conf(
        5091, sip_source_filter="off", uds_path=os.path.join(work, "off.sock")))
    if not check(f"{label}: gateway up", gw.ready, gw.text()[-600:]):
        gw.stop()
        return
    stranger = Probe(STRANGER)
    k = kinds(stranger, gw.target, stranger)["OPTIONS"]
    stranger.send(k[1], gw.target)
    got = stranger.recv_all(1.0)
    check(f"{label}: a stranger's OPTIONS gets 200", any(status_of(m) == 200 for m in got),
          [m[0] for m in got])
    maddr_l = Probe(MADDR)
    c = f"maddr-off-{rand_token(12)}@acl33"
    stranger.send(request("OPTIONS", stranger, gw.target, c,
                          via=f"SIP/2.0/UDP {STRANGER}:{maddr_l.port};branch=z9hG4bK{rand_token()};"
                              f"rport;maddr={MADDR}"), gw.target)
    maddr_checks(check, label, c, stranger, maddr_l)
    maddr_l.close()
    acl = gw.lines("[acl]")
    check(f"{label}: one [acl] line, saying the filter is off",
          len(acl) == 1 and acl[0].startswith("[acl] source filter OFF"), acl)
    stranger.close()
    finish(gw, check, label)


# ---------------------------------------------------------------------------
# 4. enforce with a registrar: the SRV set, learned
# ---------------------------------------------------------------------------

def dns_round(binary, work, check):
    label = "registrar"
    net = "127.33.8"
    gw_ip, ips = f"{net}.1", {"a": f"{net}.2", "b": f"{net}.3", "c": f"{net}.4"}
    other = f"{net}.9"
    node_port, dns_port = 5181, 15354
    srv = [(10, 10, node_port, "a.trunk.test"), (20, 10, node_port, "b.trunk.test"),
           (30, 10, node_port, "c.trunk.test")]
    zone = {"_sip._udp.trunk.test": {"SRV": list(srv)},
            "a.trunk.test": {"A": [ips["a"]]},
            "b.trunk.test": {"CNAME": "b.alt.test"}, "b.alt.test": {"A": [ips["b"]]},
            "c.trunk.test": {"A": [ips["c"]]}}
    dns = DnsStub(gw_ip, dns_port, zone, ("servfail", 4.0))
    # 10 s: refresh every 5 s
    nodes = {n: Node(n, ips[n], node_port, "ok", 10, password="harness33") for n in ips}
    for x in [dns, *nodes.values()]:
        x.start()
    conf = base_conf(5089, bind=gw_ip, register="true", registrar_uri="sip:trunk.test",
                     realm="*", username="gw", password="harness33", reg_timeout=300,
                     nameserver=f"{gw_ip}:{dns_port}", sip_source_filter="enforce",
                     uds_path=os.path.join(work, "dns.sock"), log_level=4, app_log_level=4)
    gw = Gateway(binary, work, "registrar", conf, {"TEAPORT_SIP_TEST_ACL_TTL_MS": "4000"})
    try:
        _dns_checks(gw, dns, ips, other, check, label)
    finally:
        finish(gw, check, label)
        for x in [dns, *nodes.values()]:
            x.stop()


def _options(src_ip, gw):
    p = Probe(src_ip)
    k = kinds(p, gw.target, p)["OPTIONS"]
    p.send(k[1], gw.target)
    got = p.recv_all(1.0)
    p.close()
    return [status_of(m) for m in got if h(m[1], "call-id") == k[0]]


def _dns_checks(gw, dns, ips, other, check, label):
    if not check(f"{label}: gateway up", gw.ready, gw.text()[-600:]):
        return
    t = gw.text()
    check(f"{label}: startup allowlist says the registrar's addresses are not known yet",
          "[acl] allowlist: the addresses of registrar trunk.test (none yet: learned when it "
          "resolves)" in t, [ln for ln in t.splitlines() if ln.startswith("[acl]")])
    time.sleep(0.5)
    learned = gw.lines("[acl] allowlist now")
    codes = _options(ips["a"], gw)
    check(f"{label}: before the name resolves (DNS failing), even a's OPTIONS is dropped",
          not learned and not codes, (learned, codes))

    def all_three(text):
        ln = [x for x in text.splitlines() if x.startswith("[acl] allowlist now")]
        return bool(ln) and all(ip in ln[-1] for ip in ips.values())
    check(f"{label}: once DNS answers, the allowlist learns all three SRV targets",
          gw.wait_log("", 40, all_three), gw.lines("[acl]"))
    check(f"{label}: registered via a (the SRV order)",
          gw.wait_log("[registrar] registered via a.trunk.test", 20))
    now_line = gw.lines("[acl] allowlist now")[-1] if gw.lines("[acl] allowlist now") else ""
    check(f"{label}: the allowlist line names each address's SRV target",
          all(f"{ips[n]} (registrar: " in now_line for n in ips) and "b.trunk.test" in now_line,
          now_line)
    for n in ("a", "b", "c"):
        codes = _options(ips[n], gw)
        check(f"{label}: OPTIONS from {n} ({ips[n]}) answered 200"
              + (" (registered there)" if n == "a" else " (an SRV target we are not registered on)"),
              200 in codes, codes)
    codes = _options(other, gw)
    check(f"{label}: OPTIONS from {other} (not in the SRV set) gets nothing", not codes, codes)

    # DNS fails, long enough for every cached answer and the learned-address lifetime to
    # run out; the list must not shrink.
    last_good = max([q[0] for q in dns.queries] or [0.0])
    dns.fail_mode, dns.fail_start, dns.fail_until = "servfail", time.monotonic() - dns.t0, 1e9
    # The resolver caches for 10 s at most; the learned lifetime is 4 s here. Wait for a
    # lookup that fails after both have run out.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and not any(f[0] > last_good + 15 for f in dns.failed):
        time.sleep(0.2)
    failed_late = any(f[0] > last_good + 15 for f in dns.failed)
    check(f"{label}: a lookup failed after the cache and the learned lifetime ran out",
          failed_late, dns.failed[-3:])
    for n in ("b", "c"):
        codes = _options(ips[n], gw)
        check(f"{label}: DNS failing: OPTIONS from {n} still answered (a failed lookup never "
              "shrinks the list)", 200 in codes, codes)
    # DNS back, without c.
    dns.zone["_sip._udp.trunk.test"]["SRV"] = [s for s in dns.zone["_sip._udp.trunk.test"]["SRV"]
                                               if s[3] != "c.trunk.test"]
    dns.fail_until = time.monotonic() - dns.t0

    def without_c(text):
        ln = [x for x in text.splitlines() if x.startswith("[acl] allowlist now")]
        return bool(ln) and ips["c"] not in ln[-1] and ips["a"] in ln[-1] and ips["b"] in ln[-1]
    check(f"{label}: DNS back without c: the next lookup drops c from the allowlist",
          gw.wait_log("", 60, without_c), gw.lines("[acl] allowlist now")[-2:])
    codes = _options(ips["c"], gw)
    check(f"{label}: OPTIONS from c, gone from DNS past its lifetime, gets nothing",
          not codes, codes)
    for n in ("a", "b"):
        codes = _options(ips[n], gw)
        check(f"{label}: OPTIONS from {n} still answered", 200 in codes, codes)
    # SRV gone, A record only: the warning names what the A answer leaves out (b). With no
    # SRV the REGISTER goes to the A record's address at the default port, 5060, where
    # nothing may listen (it would get a REGISTER from this test): skipped if anything does.
    if udp5060_bound():
        print(f"SKIP  {label}: the A-only warning step (something listens on UDP :5060 here)")
    else:
        dns.zone.pop("_sip._udp.trunk.test")
        dns.zone["trunk.test"] = {"A": [ips["a"]]}

        def a_only(text):
            return any(x.startswith("[acl] WARNING: registrar trunk.test resolved to its A "
                                    "records only") and ips["b"] in x for x in text.splitlines())
        check(f"{label}: SRV gone, A only: a warning names the SRV target it no longer returns",
              gw.wait_log("", 40, a_only), [x for x in gw.lines("[acl]")][-3:])
    check(f"{label}: no startup A-only warning for an SRV registrar",
          not gw.lines("[acl] WARNING: enforce"))
    check(f"{label}: registration never left a",
          not gw.grep_any(r"registered via (b|c)\.trunk\.test"))


def _grep_any(self, pattern):
    return any(re.search(pattern, ln) for ln in self.text().splitlines())


Gateway.grep_any = _grep_any


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-b", "--binary", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "build", "teaport-sip"))
    ap.add_argument("-k", help="only these rounds (comma-separated: enforce,log,budget,a-only,"
                               "off,registrar)")
    ap.add_argument("--keep", action="store_true", help="keep the logs even when it passes")
    args = ap.parse_args()
    binary = os.path.abspath(args.binary)
    if not os.access(binary, os.X_OK):
        print(f"no gateway binary at {binary}", file=sys.stderr)
        return 2
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).bind((STRANGER, 0))
    except OSError as e:
        print(f"cannot bind {STRANGER} ({e}): this test needs all of 127/8 on loopback "
              "(Linux)", file=sys.stderr)
        return 2
    work = tempfile.mkdtemp(prefix="tsip-acl-")
    check = Checks()
    rounds = {"enforce": enforce_round, "log": log_round, "budget": budget_round,
              "a-only": aonly_round, "off": off_round,
              "registrar": dns_round}
    only = args.k.split(",") if args.k else list(rounds)
    for name in only:
        print(f"--- {name}", flush=True)
        rounds[name](binary, work, check)
    if check.fails:
        print(f"\nFAIL: {len(check.fails)} check(s) failed; logs in {work}")
        return 1
    if args.keep:
        print(f"logs in {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    print("\nPASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
