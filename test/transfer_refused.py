#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""The gateway never transfers a call and takes no subscriptions.

pjsua follows a call transfer by itself unless the application says no: an in-dialog
REFER is answered 202 and pjsua INVITEs the Refer-To URI (through the account, so with a
registered trunk a caller could dial out on the trunk's credentials), and an INVITE whose
Replaces header names the call that is up is answered 200 and takes the call over. The
gateway refuses both, 403, in every state of the line, statelessly (exactly one response
per request received), and logs each refusal without the caller or the target. It also
refuses every SUBSCRIBE: pjsua accepted a presence SUBSCRIBE from anyone, NOTIFYed the
Contact it named and answered that Contact's 401 with the trunk's credentials.

One gateway (127.0.0.1:5095, register = false, auto_answer = false). A UDP socket listens
at the Refer-To target the whole time; ANY packet that reaches it fails the run.

  1. Call A rings. An INVITE with Replaces naming A gets 403; A still rings.
  2. The brain answers A. A REFER gets 403, and so does one with Refer-Sub: false (pjsua's
     other REFER path). Then 100 REFERs, unpaced: every one gets 403, and one more after
     them still does.
  3. An INVITE with Replaces naming A (up) gets 403, and so does one naming no call. One
     that is never ACKed gets exactly one 403 (no retransmissions), and a retransmission
     of it one more, with the same To-tag. SUBSCRIBE, MESSAGE, NOTIFY in A's dialog: 403.
  4. No NOTIFY and no BYE reached A's caller; audio flows both ways (a tone from the brain
     reaches A's RTP socket, a tone from A reaches the brain); A's BYE gets 200 and the
     brain sees A connect once and end once.
  5. The line is idle: an INVITE with Replaces naming A (ended) gets 403.
  6. Call B is answered and the brain hangs it up; B's caller holds back the 200 for the
     gateway's BYE. An INVITE with Replaces naming B, which pjsua still has as up while
     its BYE is outstanding, gets 403.
  7. The line is idle: an out-of-dialog MESSAGE and NOTIFY get one 403 each, and 2000
     MESSAGEs a second for 6 s leave the gateway's memory flat. Then call D rings and is
     answered as usual.
  8. The brain heard of A, B and D only. The log has the refusals, rate-limited, and
     never the Refer-To target. SIGTERM: exit 0, no sanitizer report.
  9. A second gateway (port + 1000) with register = true and trunk credentials, against a
     stub registrar: an out-of-dialog presence SUBSCRIBE whose Contact answers 401 gets
     exactly one 403, and nothing at all reaches the Contact.

On main before the fix: 1 gets 481 (pjsip's own refusal); 2 gets 202, NOTIFYs follow and
the target receives INVITEs, and about 15 REFERs into the burst the gateway aborts (an
ioqueue assertion). Without the burst, 3 gets 200 and A is BYEd, and 6 gets 200: the
replacing call is up with no pj::Call behind it, so refusing in pj::Call's callbacks
alone would not stop a REFER in it (pjsua2 leaves 202 when it finds no call object). 9
gets 200 and the Contact receives NOTIFYs. With the first (stateful) fix, the unACKed
INVITE's 403 came 3 times in 2 s. About 25 s.

  python3 test/transfer_refused.py [-b build/teaport-sip] [-p PORT]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import array
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Brain, Checks, Gateway, answer, bye, final  # noqa: E402
from ring_before_answer import MSG_CONTROL, Uac, h, parse, rand_token, status, wait_ready  # noqa: E402

REFUSED = 403
BURST = 100
MSG_AUDIO_IN, MSG_AUDIO_OUT = 0x20, 0x21
TARGET_USER = "xfer-target-29"  # must never appear in the gateway's log
TRUNK_USER = "trunkuser-29"


class Listener(threading.Thread):
    """The Refer-To target: records every datagram that reaches it."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.got = []
        self.done = threading.Event()

    def run(self):
        while not self.done.is_set():
            r, _, _ = select.select([self.sock], [], [], 0.05)
            if r:
                d = self.sock.recv(65535)
                self.got.append(d.split(b"\r\n", 1)[0].decode(errors="replace"))


class Caller(Uac):
    """A Uac with an RTP socket of its own, which its SDP offers."""

    def __init__(self, target):
        self.media = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.media.bind(("127.0.0.1", 0))
        super().__init__(target)

    def sdp(self, version=1):
        return ("v=0\r\n"
                f"o=- 4242 {version} IN IP4 127.0.0.1\r\n"
                "s=xfer\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                f"m=audio {self.media.getsockname()[1]} RTP/AVP 0\r\n"
                "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")

    def invite_with(self, extra):
        sdp = self.sdp()
        self.send(self.head("INVITE", 1) + extra + "Content-Type: application/sdp\r\n"
                  f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")

    def raw(self, pred, timeout):
        """The next message of this dialog that satisfies pred, unanswered (Uac.recv
        answers every request 200)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r, _, _ = select.select([self.sock], [], [], max(0.0, deadline - time.monotonic()))
            if not r:
                break
            m = parse(self.sock.recvfrom(65535)[0])
            if h(m[1], "call-id") == self.call_id and pred(m):
                return m
        return None

    def reply(self, req, code=200, reason="OK"):
        _, hdrs, _ = req
        lines = [f"SIP/2.0 {code} {reason}"] + [f"Via: {v}" for v in hdrs.get("via", [])]
        lines += [f"From: {h(hdrs, 'from')}", f"To: {h(hdrs, 'to')}",
                  f"Call-ID: {self.call_id}", f"CSeq: {h(hdrs, 'cseq')}",
                  "Content-Length: 0", "", ""]
        self.send("\r\n".join(lines))


class AudioBrain(Brain):
    """Brain that also keeps the loudest audio_in sample it was sent."""

    def __init__(self, path):
        self.peak = 0
        super().__init__(path)

    def _read(self):
        while True:
            try:
                d = self.s.recv(65536)
            except OSError:
                d = b""
            if not d:
                with self.cv:
                    self.closed = True
                    self.cv.notify_all()
                return
            if d[0] == MSG_AUDIO_IN and len(d) > 6:
                a = array.array("h", d[5:5 + (len(d) - 5) // 2 * 2])
                self.peak = max(self.peak, max(abs(x) for x in a))
            elif d[0] == MSG_CONTROL:
                m = json.loads(d[1:])
                if m["type"] == "call.incoming":
                    self.stream = m["stream"]
                with self.cv:
                    self.msgs.append(m)
                    self.cv.notify_all()


def tag(hdr):
    m = re.search(r";\s*tag=([^;>\s]+)", hdr)
    return m.group(1) if m else ""


def replaces(call, gw_tag):
    """The Replaces header naming `call`'s dialog as the gateway knows it: its To-tag is
    the gateway's (local) tag, its From-tag the caller's."""
    return f"Replaces: {call.call_id};to-tag={gw_tag};from-tag={call.ftag}\r\n"


def refer_text(uac, ok, cseq, target_port, extra=""):
    m = re.search(r"<([^>]+)>", h(ok[1], "contact"))
    text = uac.head("REFER", cseq, branch=rand_token(), to=h(ok[1], "to"),
                    ruri=m.group(1) if m else uac.ruri)
    return (text + f"Refer-To: <sip:{TARGET_USER}@127.0.0.1:{target_port}>\r\n"
            f"Referred-By: <sip:caller@127.0.0.1:{uac.port}>\r\n{extra}Content-Length: 0\r\n\r\n")


def is_refer_final(m):
    return "REFER" in h(m[1], "cseq") and (status(m) or 0) >= 200


def replaces_round(gw, check, label, call, gw_tag):
    """An INVITE with Replaces naming `call` (None: a dialog that never existed), from a
    caller of its own. Returns (its final response, the caller)."""
    r = Caller(gw.target)
    hdr = replaces(call, gw_tag) if call else \
        f"Replaces: {rand_token(16)}@nowhere;to-tag={rand_token(8)};from-tag={rand_token(8)}\r\n"
    r.invite_with(hdr)
    fin = r.until(final, 5, [])
    check(f"{label}: refused {REFUSED}", status(fin) == REFUSED, fin and fin[0])
    if fin and status(fin) >= 300:
        r.ack(h(fin[1], "to"))
    elif fin and status(fin) == 200:
        r.ack(h(fin[1], "to"), fin)
    return fin, r


def tone_rtp(caller, dest, n):
    """n packets (20 ms) of a full-scale 500 Hz square wave in PCMU: 0x00 and 0x80 are
    mu-law's two extremes."""
    payload = (bytes([0x00]) * 8 + bytes([0x80]) * 8) * 10
    ssrc = 0x29292929
    for i in range(n):
        caller.media.sendto(struct.pack("!BBHII", 0x80, 0, i, i * 160, ssrc) + payload, dest)
        time.sleep(0.02)


def media_addr(ok):
    body = ok[2]
    c = re.search(r"c=IN IP4 (\S+)", body)
    m = re.search(r"m=audio (\d+)", body)
    return (c.group(1), int(m.group(1))) if c and m else None


def drain(sock):
    while select.select([sock], [], [], 0)[0]:
        sock.recv(2048)


def loud_rtp(caller, timeout):
    """RTP packets reaching the caller in `timeout` whose PCMU is not near silence."""
    n = 0
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r, _, _ = select.select([caller.media], [], [], max(0.0, deadline - time.monotonic()))
        if not r:
            break
        d = caller.media.recv(2048)
        if len(d) > 12 and any((b & 0x7F) < 0x60 for b in d[12:]):
            n += 1
    return n


def unacked_replaces(gw, check):
    """An INVITE with Replaces that is never ACKed: exactly one 403 per INVITE received
    (a stateful refusal would retransmit it ~11 times, to wherever the Via points), and a
    retransmission of the INVITE gets another, with the same To-tag."""
    u = Caller(gw.target)
    u.invite_with(f"Replaces: {rand_token(16)}@nowhere;to-tag=a;from-tag=b\r\n")
    seen = []
    u.until(lambda m: False, 2.2, seen)  # 403 retransmits would come at 0.5 and 1.5 s
    codes = [status(m) for m in seen]
    check("unACKed INVITE with Replaces: one 403, never retransmitted", codes == [REFUSED],
          codes)
    u.invite_with(f"Replaces: {rand_token(16)}@nowhere;to-tag=a;from-tag=b\r\n")  # same branch
    again = u.until(final, 2, [])
    check("its retransmission: one more 403, same To-tag",
          status(again) == REFUSED and seen and tag(h(again[1], "to")) == tag(h(seen[0][1], "to")),
          again and again[0])
    if again:
        u.ack(h(again[1], "to"))


class Responder(threading.Thread):
    """A UDP SIP endpoint that answers every request with answer(start, hdrs) (a status
    line and extra headers, or None for no answer) and records what it got."""

    def __init__(self, answer_fn):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.answer_fn = answer_fn
        self.got = []
        self.done = threading.Event()

    def run(self):
        while not self.done.is_set():
            if not select.select([self.sock], [], [], 0.05)[0]:
                continue
            d, addr = self.sock.recvfrom(65535)
            start, hdrs, _ = parse(d)
            self.got.append(d.decode(errors="replace"))
            if start.startswith("SIP/2.0"):
                continue
            ans = self.answer_fn(start, hdrs)
            if not ans:
                continue
            line, extra = ans
            to = h(hdrs, "to")
            lines = [line] + [f"Via: {v}" for v in hdrs.get("via", [])]
            lines += [f"From: {h(hdrs, 'from')}",
                      f"To: {to}" + ("" if "tag=" in to else f";tag={rand_token(6)}"),
                      f"Call-ID: {h(hdrs, 'call-id')}", f"CSeq: {h(hdrs, 'cseq')}"]
            lines += extra + ["Content-Length: 0", "", ""]
            self.sock.sendto("\r\n".join(lines).encode(), addr)


class RegGateway(Gateway):
    """A gateway with register = true against a stub registrar: an account with trunk
    credentials."""

    def __init__(self, binary, work, name, port, registrar_port):
        self.dir = os.path.join(work, name)
        os.makedirs(self.dir)
        self.sock = os.path.join(self.dir, "gw.sock")
        self.logpath = os.path.join(self.dir, "gateway.log")
        conf = os.path.join(self.dir, "gw.conf")
        with open(conf, "w") as f:
            f.write(f"bind_addr = 127.0.0.1\nsip_port = {port}\n"
                    f"id_uri = sip:svc@127.0.0.1:{port}\nregister = true\n"
                    f"registrar_uri = sip:127.0.0.1:{registrar_port}\nrealm = *\n"
                    f"username = {TRUNK_USER}\npassword = not-a-real-password\n"
                    "nameserver = none\nreg_failover = false\n"
                    f"uds_path = {self.sock}\nauto_answer = false\naec = false\n"
                    "log_level = 3\napp_log_level = 3\n")
        env = dict(os.environ)
        opts = env.get("ASAN_OPTIONS", "halt_on_error=1:detect_leaks=0")
        if "log_path=" not in opts:
            opts += ":log_path=" + os.path.join(self.dir, "asan")
        env["ASAN_OPTIONS"] = opts
        self.log = open(self.logpath, "w")
        self.proc = subprocess.Popen([binary, conf], stdout=self.log,
                                     stderr=subprocess.STDOUT, env=env)
        wait_ready(self.proc, self.logpath)
        self.target = ("127.0.0.1", port)


def subscribe_round(args, work, check):
    """an out-of-dialog presence SUBSCRIBE to a gateway with a registered
    trunk account. Before the fix it got 200, and the gateway NOTIFYed the Contact the
    subscriber chose and answered its 401 with the trunk's credentials. Now: 403, and the
    Contact (which would challenge) receives nothing at all."""
    registrar = Responder(lambda start, hdrs: (
        ("SIP/2.0 200 OK", [f"Contact: {h(hdrs, 'contact')};expires=60", "Expires: 60"])
        if start.startswith("REGISTER") else None))
    challenger = Responder(lambda start, hdrs: (
        "SIP/2.0 401 Unauthorized",
        ['WWW-Authenticate: Digest realm="sbc.example", nonce="n29", qop="auth", '
         'algorithm=MD5']))
    registrar.start()
    challenger.start()
    gw = RegGateway(args.binary, work, "subscribe", args.port + 1000, registrar.port)
    try:
        if not check("subscribe: gateway up", os.path.exists(gw.sock)):
            return
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not any(
                g.startswith("REGISTER") for g in registrar.got):
            time.sleep(0.05)
        check("subscribe: the gateway REGISTERed with the stub registrar",
              any(g.startswith("REGISTER") for g in registrar.got))
        u = Uac(gw.target)
        text = u.head("SUBSCRIBE", 1).replace(
            f"Contact: <sip:caller@127.0.0.1:{u.port}>",
            f"Contact: <sip:{TARGET_USER}@127.0.0.1:{challenger.port}>")
        u.send(text + "Event: presence\r\nExpires: 3600\r\nContent-Length: 0\r\n\r\n")
        seen = []
        u.until(lambda m: False, 2.5, seen)
        codes = [status(m) for m in seen]
        check(f"subscribe: an out-of-dialog presence SUBSCRIBE gets one {REFUSED}",
              codes == [REFUSED], codes)
        time.sleep(1.0)
        check("subscribe: nothing at all reached its Contact (no NOTIFY, no credentials)",
              not challenger.got, [g.split("\r\n", 1)[0] for g in challenger.got][:5])
    finally:
        registrar.done.set()
        challenger.done.set()
        rc, san = gw.stop()
        check("subscribe: no sanitizer report", not san, san)
        check("subscribe: the gateway exited 0 on SIGTERM", rc == 0, rc)
    check("subscribe: the log names the refusal",
          any("[xfer]" in ln and "SUBSCRIBE" in ln for ln in gw.text().splitlines()))


def rss_kb(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(re.search(r"VmRSS:\s+(\d+)", f.read()).group(1))


def udp_drops():
    """Datagrams this network namespace dropped because a socket's buffer was full."""
    with open("/proc/net/snmp") as f:
        names, values = [ln.split() for ln in f if ln.startswith("Udp:")]
    return int(values[names.index("RcvbufErrors")])


def message_flood(gw, check):
    """MESSAGE and NOTIFY outside any dialog: one stateless 403 each. pjsua's own 200s held
    ~15 KB each for 32 s, so a flood ran a small box out of memory."""
    for method, extra in (("MESSAGE", "Content-Type: text/plain\r\n"),
                          ("NOTIFY", "Event: message-summary\r\nSubscription-State: active\r\n")):
        u = Uac(gw.target)
        u.send(u.head(method, 1) + extra + "Content-Length: 0\r\n\r\n")
        seen = []
        u.until(lambda m: False, 1.0, seen)
        codes = [status(m) for m in seen]
        check(f"idle: an out-of-dialog {method} gets one {REFUSED}", codes == [REFUSED], codes)

    u = Uac(gw.target)
    before, sent, answered, drops = rss_kb(gw.proc.pid), 0, 0, udp_drops()
    u.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    start = time.monotonic()
    while time.monotonic() - start < 6:
        for _ in range(20):
            u.sock.sendto((u.head("MESSAGE", 2 + sent, branch=rand_token())
                           + "Content-Length: 0\r\n\r\n").encode(), gw.target)
            sent += 1
        while select.select([u.sock], [], [], 0)[0]:
            answered += u.sock.recv(65535).startswith(b"SIP/2.0 403 ")
        time.sleep(max(0, start + sent / 2000 - time.monotonic()))
    while select.select([u.sock], [], [], 0.5)[0]:
        answered += u.sock.recv(65535).startswith(b"SIP/2.0 403 ")
    grown = (rss_kb(gw.proc.pid) - before) / 1024
    # A loaded machine drops UDP, in either direction: those are not missing answers.
    drops = udp_drops() - drops
    check(f"flood: {sent} MESSAGEs refused {REFUSED}, at most one answer each",
          sent * 0.99 <= answered + drops and answered <= sent, (answered, drops))
    print(f"      {answered} answers, {drops} datagrams dropped by the kernel")
    # AddressSanitizer keeps freed memory in quarantine, so there RSS says nothing.
    with open(f"/proc/{gw.proc.pid}/exe", "rb") as f:
        asan = b"__asan_init" in f.read()
    if not asan:
        check("flood: the gateway's memory stays flat", grown < 20, f"{grown:.0f} MB more")


def run(args, work, check):
    start = time.monotonic()
    gw = Gateway(args.binary, work, "xfer", args.port, {})
    if not check("gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    victim = Listener()
    victim.start()
    brain = AudioBrain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        # 1. Ringing.
        a = Caller(gw.target)
        a.invite()
        rng = a.until(lambda m: status(m) == 180 or final(m), 5, [])
        check("A rings (180)", status(rng) == 180, rng and rng[0])
        gw_tag = tag(h(rng[1], "to")) if rng else ""
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "early", 3)
        replaces_round(gw, check, "ringing: INVITE with Replaces naming A", a, gw_tag)
        later = []
        a.until(lambda m: False, 0.3, later)
        check("ringing: A still rings (no final response, no CANCEL)",
              not any(status(m) and status(m) >= 200 for m in later)
              and "disconnected" not in brain.states(a.call_id), [m[0] for m in later])

        # 2. Up: REFERs.
        ok = answer(brain, a, check, "A")
        if not ok:
            return
        check("A is confirmed", brain.wait(lambda m: m.get("call_id") == a.call_id
                                           and m.get("state") == "confirmed", 5) is not None)
        seen = []
        a.send(refer_text(a, ok, 2, victim.port))
        r = a.until(is_refer_final, 3, seen)
        check(f"up: REFER refused {REFUSED}", status(r) == REFUSED, r and r[0])
        a.send(refer_text(a, ok, 3, victim.port, "Refer-Sub: false\r\n"))
        r = a.until(is_refer_final, 3, seen)
        check(f"up: REFER with Refer-Sub: false refused {REFUSED}", status(r) == REFUSED,
              r and r[0])

        cseq0 = 10
        for i in range(BURST):
            a.send(refer_text(a, ok, cseq0 + i, victim.port))
        codes = {}
        deadline = time.monotonic() + 10
        while sum(codes.values()) < BURST and time.monotonic() < deadline:
            r = a.until(is_refer_final, deadline - time.monotonic(), seen)
            if r is None:
                break
            codes[status(r)] = codes.get(status(r), 0) + 1
        check(f"burst: all {BURST} unpaced REFERs refused {REFUSED}",
              codes.get(REFUSED, 0) == BURST, codes)
        if not check("burst: the gateway is still up", gw.alive()):
            return
        a.send(refer_text(a, ok, cseq0 + BURST, victim.port))
        r = a.until(is_refer_final, 3, seen)
        check(f"burst: a REFER after it is still refused {REFUSED}", status(r) == REFUSED,
              r and r[0])

        # 3. Up: INVITEs with Replaces.
        fin, rr = replaces_round(gw, check, "up: INVITE with Replaces naming A", a, gw_tag)
        if fin and status(fin) == 200:  # main: rr took A over; end it
            bye(rr, fin)
        replaces_round(gw, check, "up: INVITE with Replaces naming no dialog", None, "")
        unacked_replaces(gw, check)
        m = re.search(r"<([^>]+)>", h(ok[1], "contact"))
        for n, (method, extra) in enumerate((
                ("SUBSCRIBE", "Event: refer\r\nExpires: 60\r\n"),
                ("MESSAGE", "Content-Type: text/plain\r\n"),
                ("NOTIFY", "Event: refer\r\nSubscription-State: active\r\n"))):
            a.send(a.head(method, cseq0 + BURST + 1 + n, branch=rand_token(), to=h(ok[1], "to"),
                          ruri=m.group(1) if m else a.ruri)
                   + extra + "Content-Length: 0\r\n\r\n")
            r = a.until(lambda mm: method in h(mm[1], "cseq") and (status(mm) or 0) >= 200,
                        3, seen)
            check(f"up: {method} in A's dialog refused {REFUSED}", status(r) == REFUSED,
                  r and r[0])

        # 4. A is untouched, and still a call.
        a.until(lambda m: False, 1.0, seen)
        bad = [m[0] for m in seen if m[0].startswith(("NOTIFY", "BYE"))]
        check("up: no NOTIFY and no BYE reached A's caller", not bad, bad[:5])
        check("up: the brain still has A up (no disconnected)",
              "disconnected" not in brain.states(a.call_id), brain.states(a.call_id))
        drain(a.media)
        frame = array.array("h", ([12000] * 16 + [-12000] * 16) * 10).tobytes()  # 20 ms
        for _ in range(50):
            try:
                brain.s.send(struct.pack("<BI", MSG_AUDIO_OUT, brain.stream) + frame)
            except OSError:
                break
            time.sleep(0.02)
        n = loud_rtp(a, 1.0)
        check("up: the brain's audio reaches A's caller (RTP)", n >= 10, f"{n} loud packets")
        dest = media_addr(ok)
        check("up: the 200 has the gateway's media address", dest is not None)
        if dest:
            brain.peak = 0
            tone_rtp(a, dest, 50)
            time.sleep(0.3)
            check("up: A's audio reaches the brain (audio_in)", brain.peak > 2000,
                  f"peak {brain.peak}")
        r = bye(a, ok, cseq=cseq0 + BURST + 2)
        check("A's BYE: 200", status(r) == 200, r and r[0])
        check("the brain sees A end",
              brain.wait(lambda m: m.get("call_id") == a.call_id
                         and m.get("state") == "disconnected", 5) is not None)
        st = brain.states(a.call_id)
        check("the brain saw A confirmed once and disconnected once",
              st.count("confirmed") == 1 and st.count("disconnected") == 1, st)

        # 5. Idle.
        time.sleep(0.2)
        replaces_round(gw, check, "idle: INVITE with Replaces naming A (ended)", a, gw_tag)

        # 6. The gateway's BYE outstanding.
        b = Caller(gw.target)
        b.invite()
        rng = b.until(lambda m: status(m) == 180 or final(m), 5, [])
        check("B rings (180)", status(rng) == 180, rng and rng[0])
        b_tag = tag(h(rng[1], "to")) if rng else ""
        okb = answer(brain, b, check, "B")
        if okb:
            brain.send({"type": "call.hangup", "call_id": b.call_id})
            byereq = b.raw(lambda m: m[0].startswith("BYE"), 5)
            check("B: the brain's hangup sends B's caller a BYE", byereq is not None)
            fin, rb = replaces_round(
                gw, check, "hanging up: INVITE with Replaces naming B, its BYE unanswered",
                b, b_tag)
            if fin and status(fin) == 200:
                # main: rb is up with no call object; a REFER in it would dial out (the
                # listener catches that). End it.
                rb.send(refer_text(rb, fin, 2, victim.port))
                rb.until(is_refer_final, 2, [])
                bye(rb, fin, cseq=3)
            if byereq:
                b.reply(byereq)
            check("the brain sees B end",
                  brain.wait(lambda m: m.get("call_id") == b.call_id
                             and m.get("state") == "disconnected", 5) is not None)

        # 7. MESSAGE and NOTIFY on an idle line, a flood of them included; then a normal call.
        time.sleep(0.3)
        message_flood(gw, check)
        d = Caller(gw.target)
        d.invite()
        rng = d.until(lambda m: status(m) == 180 or final(m), 5, [])
        check("D rings (180)", status(rng) == 180, rng and rng[0])
        okd = answer(brain, d, check, "D")
        if okd:
            check("D is confirmed", brain.wait(lambda m: m.get("call_id") == d.call_id
                                               and m.get("state") == "confirmed", 5)
                  is not None)
            r = bye(d, okd)
            check("D's BYE: 200", status(r) == 200, r and r[0])

        # 8. What the brain heard, and the log.
        time.sleep(0.5)
        heard = {m.get("call_id") for m in brain.msgs if m.get("type") == "call.incoming"}
        check("the brain heard of A, B and D only",
              heard == {a.call_id, b.call_id, d.call_id}, sorted(heard))
        check("the gateway is still up", gw.alive())
    finally:
        brain.close()
        time.sleep(0.5)
        victim.done.set()
        victim.join()
        check("nothing at all reached the Refer-To target", not victim.got, victim.got[:5])
        rc, san = gw.stop()
        check("no sanitizer report", not san, san)
        check("the gateway exited 0 on SIGTERM", rc == 0, rc)
    text = gw.text()
    # "in", not startswith: a line of pjsip's (stdout) could in principle precede one.
    lines = [ln for ln in text.splitlines() if "[xfer]" in ln]
    check("the log has the refusals", any("REFER" in ln for ln in lines)
          and any("Replaces" in ln for ln in lines)
          and any("SUBSCRIBE" in ln for ln in lines), lines[:3])
    # At most 5 a second and a summary.
    limit = 6 * (time.monotonic() - start + 1)
    check("the log is rate-limited (a summary, not a line per refusal)",
          0 < len(lines) <= limit and any("not logged one by one" in ln for ln in lines),
          f"{len(lines)} lines")
    check("the log never names the Refer-To target", TARGET_USER not in text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5095)
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="xfer-")
    check = Checks()
    run(args, work, check)
    subscribe_round(args, work, check)
    if check.fails:
        for d in sorted(os.listdir(work)):
            for f in sorted(os.listdir(os.path.join(work, d))):
                if f.startswith(("asan", "tsan")):
                    with open(os.path.join(work, d, f), errors="replace") as fh:
                        print(f"==== {d}/{f}\n" + fh.read()[:6000])
        print(f"RESULT: FAIL ({len(check.fails)})  logs in {work}")
        sys.exit(1)
    shutil.rmtree(work, ignore_errors=True)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
