#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Registrar failover harness: where every REGISTER goes, and how many.

Each scenario runs a hand-launched gateway against an in-process DNS stub and up to
three scriptable registrar stubs, all on its own 127.77.<n>.0/24 loopback block, and
then checks the REGISTERs the stubs saw: which node got them, when, and how many.
Providers rate-limit, and may grant a binding as short as 60 s, so REGISTER rate is the
property that matters most, and every scenario carries a ceiling on it. Stdlib only.

  python3 test/registrar_failover.py [-b build/teaport-sip] [-k name[,name]] [--list]
  python3 test/registrar_failover.py --table 420 --before OLD_BINARY -b NEW_BINARY

--table runs the rate scenarios against both binaries for that many seconds and
prints REGISTERs per minute before and after. The "before" binary is pointed at the
first node's IP, which is what the original gateway resolved the provider's name to.

Never touches :5060: every address is 127.77.x.x (or 127.0.0.1 on
a scenario-specific port), and the harness refuses to start a gateway otherwise.
"""
import argparse
import hashlib
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

LIVE_PORT = 5060
NODE_PORT = 5081
GW_PORT = 5080
DNS_PORT = 15353
USER, PASSWORD = "gw", "harness"
HASHES = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}
OFFERS = {"sha256": ["SHA-256"], "sha256-md5": ["SHA-256", "MD5"], "sha512-256": ["SHA-512-256"]}


def now():
    return time.monotonic()


# ---------------------------------------------------------------------------
# DNS stub
# ---------------------------------------------------------------------------

def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".") if p) + b"\0"


class DnsStub(threading.Thread):
    """Authoritative answers from `zone`, NXDOMAIN for any name it does not know.

    zone: {name: {"A": [ip], "CNAME": target, "SRV": [(prio, weight, port, target)]}}
    fail: (mode, until) or (mode, start, until) -- from `start` (default 0) until
          `until` s into the scenario every query is answered SERVFAIL (mode
          "servfail") or dropped (mode "drop"): a resolver outage."""

    def __init__(self, ip, port, zone, fail=None):
        super().__init__(daemon=True)
        self.zone = {k.lower().strip("."): v for k, v in zone.items()}
        fail = fail or (None, 0.0)
        self.fail_mode, self.fail_start, self.fail_until = \
            (fail[0], 0.0, fail[1]) if len(fail) == 2 else fail
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, port))
        self.sock.settimeout(0.2)
        self.queries = []  # (t, name, qtype)
        self.failed = []   # (t, name, qtype) answered SERVFAIL or dropped by `fail`
        self.t0 = now()
        self.running = True

    def rr(self, name, typ, rdata):
        return dns_name(name) + struct.pack(">HHIH", typ, 1, 60, len(rdata)) + rdata

    def answer(self, name, qtype):
        ans, cur = [], name
        for _ in range(6):
            rec = self.zone.get(cur)
            if rec is None:
                return ans, (3 if not ans else 0)
            if qtype == 33 and "SRV" in rec:
                ans += [self.rr(cur, 33, struct.pack(">HHH", p, w, po) + dns_name(t))
                        for p, w, po, t in rec["SRV"]]
            elif qtype == 1 and "A" in rec:
                ans += [self.rr(cur, 1, socket.inet_aton(ip)) for ip in rec["A"]]
            elif "CNAME" in rec:
                ans.append(self.rr(cur, 5, dns_name(rec["CNAME"])))
                cur = rec["CNAME"].lower().strip(".")
                continue
            return ans, 0
        return ans, 2

    def run(self):
        while self.running:
            try:
                data, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                qid = struct.unpack(">H", data[:2])[0]
                i, labels = 12, []
                while data[i]:
                    labels.append(data[i + 1:i + 1 + data[i]].decode())
                    i += 1 + data[i]
                qtype = struct.unpack(">H", data[i + 1:i + 3])[0]
                name = ".".join(labels).lower()
                t = now() - self.t0
                if self.fail_mode and self.fail_start <= t < self.fail_until:
                    self.failed.append((t, name, qtype))
                    if self.fail_mode == "drop":
                        continue
                    hdr = struct.pack(">HHHHHH", qid, 0x8400 | 2, 1, 0, 0, 0)  # SERVFAIL
                    self.sock.sendto(hdr + data[12:i + 5], peer)
                    continue
                ans, rcode = self.answer(name, qtype)
                hdr = struct.pack(">HHHHHH", qid, 0x8400 | rcode, 1, len(ans), 0, 0)
                self.sock.sendto(hdr + data[12:i + 5] + b"".join(ans), peer)
                self.queries.append((now() - self.t0, name, qtype))
            except (IndexError, struct.error, UnicodeDecodeError):
                continue

    def stop(self):
        self.running = False
        self.sock.close()


# ---------------------------------------------------------------------------
# Registrar stub
# ---------------------------------------------------------------------------

class Node(threading.Thread):
    """A registrar that answers per `modes` (the last one repeats). A mode applies to
    a registration attempt: an unauthenticated REGISTER starts the next one, the
    authenticated re-send belongs to it.

      ok        401 challenge, then 200 OK (Expires: `grant`, or what was asked)
      sha256, sha256-md5, sha512-256  as ok, but the challenge offers these algorithms
      authfail  401 challenge, then 401 again for the credentials (a wrong password)
      503[:N]   503, with Retry-After: N and a Warning when N is given
      403[:N]   403 Forbidden, with Retry-After: N when N is given
      ok0       as ok, but for no time (Expires: 0)
      nat       as ok, but answers as if it saw us at another address: 203.0.113.9:40000
      drop      no answer at all (a silent node)"""

    def __init__(self, name, ip, port, modes, grant=None, user=USER, password=PASSWORD):
        super().__init__(daemon=True)
        self.name, self.ip, self.port = name, ip, port
        self.addr = f"{ip}:{port}"
        self.modes = modes.split(",")
        self.grant = grant
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, port))
        self.sock.settimeout(0.2)
        self.events = []   # dicts: t, key, auth, expires, action, retrans
        self.replies = {}  # (call-id, cseq) -> reply bytes or None
        self.attempt = -1
        self.user, self.password = user, password
        self.used = []  # the algorithm of each correct digest
        self.t0 = now()
        self.running = True

    @staticmethod
    def hdrs(msg, name):
        out = []
        for line in msg.split("\r\n"):
            k, _, v = line.partition(":")
            if k.strip().lower() == name.lower():
                out.append(v.strip())
        return out

    def reply(self, msg, peer, code, reason, extra=()):
        seen = ("203.0.113.9", 40000) if "nat" in self.modes else peer
        lines = [f"SIP/2.0 {code} {reason}"]
        for v in self.hdrs(msg, "Via"):
            if re.search(r";rport(?!=)", v):
                v = re.sub(r";rport(?!=)", f";rport={seen[1]}", v, count=1) + f";received={seen[0]}"
            lines.append("Via: " + v)
        to = self.hdrs(msg, "To")[0]
        if ";tag=" not in to:
            to += ";tag=" + uuid.uuid4().hex[:8]
        lines += ["From: " + self.hdrs(msg, "From")[0], "To: " + to,
                  "Call-ID: " + self.hdrs(msg, "Call-ID")[0], "CSeq: " + self.hdrs(msg, "CSeq")[0],
                  f"Server: failover-stub-{self.name}"]
        lines += list(extra)
        lines += ["Content-Length: 0", "", ""]
        return "\r\n".join(lines).encode()

    def verified(self, msg):
        """Whether the request's digest is right, by the algorithm it names; notes which."""
        f = {k.lower(): q or v for k, q, v in
             re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', self.hdrs(msg, "Authorization")[0])}
        algorithm = f.get("algorithm", "MD5").upper()
        if algorithm not in HASHES:
            return False
        self.used.append(algorithm)

        def digest(*parts):
            return HASHES[algorithm](":".join(parts).encode()).hexdigest()
        ha1 = digest(self.user, f["realm"], self.password)
        ha2 = digest("REGISTER", f["uri"])
        mid = [f["nc"], f["cnonce"], f["qop"]] if "qop" in f else []
        return f["response"] == digest(ha1, f["nonce"], *mid, ha2)

    def challenge(self, msg, peer, algorithms=("MD5",), qop=False):
        return self.reply(msg, peer, 401, "Unauthorized",
                          [f'WWW-Authenticate: Digest realm="trunk.test", nonce="{uuid.uuid4().hex}", '
                           f'algorithm={a}' + (', qop="auth"' if qop else "")
                           for a in algorithms])

    def run(self):
        while self.running:
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            msg = data.decode(errors="replace")
            if not msg.startswith("REGISTER "):
                continue
            try:
                key = (self.hdrs(msg, "Call-ID")[0], self.hdrs(msg, "CSeq")[0])
            except IndexError:
                continue
            auth = bool(self.hdrs(msg, "Authorization"))
            exp = (self.hdrs(msg, "Expires") or ["?"])[0]
            t = now() - self.t0
            if key in self.replies:  # a retransmission: same answer (or silence)
                self.events.append(dict(t=t, key=key, auth=auth, expires=exp,
                                        action="retrans", retrans=True))
                if self.replies[key]:
                    self.sock.sendto(self.replies[key], peer)
                continue
            if not auth:
                self.attempt += 1
            mode = self.modes[min(max(self.attempt, 0), len(self.modes) - 1)]
            out = None
            if mode.startswith("503"):
                extra = []
                if ":" in mode:
                    extra = [f"Retry-After: {mode.split(':')[1]}",
                             f'Warning: 399 {self.name}.trunk.test "Maintenance"']
                out = self.reply(msg, peer, 503, "Service Unavailable", extra)
            elif mode.startswith("403"):
                out = self.reply(msg, peer, 403, "Forbidden",
                                 [f"Retry-After: {mode[4:]}"] if mode[4:] else [])
            elif mode == "authfail" or (mode in ("ok", "ok0", "nat") and not auth):
                out = self.challenge(msg, peer)
            elif mode in OFFERS and not auth:
                out = self.challenge(msg, peer, OFFERS[mode], qop=True)
            elif (mode in OFFERS or mode in ("ok", "ok0", "nat")) and auth and not self.verified(msg):
                out = self.reply(msg, peer, 403, "Forbidden (wrong digest)")
            elif mode in ("ok", "ok0", "nat") or mode in OFFERS:
                granted = exp if exp == "0" or self.grant is None else str(self.grant)
                granted = "0" if mode == "ok0" else granted if granted != "?" else "300"
                contact = self.hdrs(msg, "Contact")[0]
                out = self.reply(msg, peer, 200, "OK",
                                 [f"Contact: {contact};expires={granted}", f"Expires: {granted}"])
            self.replies[key] = out
            self.events.append(dict(t=t, key=key, auth=auth, expires=exp, action=mode,
                                    retrans=False, via=self.hdrs(msg, "Via")[0]))
            if out:
                self.sock.sendto(out, peer)

    def stop(self):
        self.running = False
        self.sock.close()

    def txns(self, until=None):
        """First transmission of each REGISTER request (no retransmissions)."""
        return [e for e in self.events if not e["retrans"] and (until is None or e["t"] < until)]


# ---------------------------------------------------------------------------
# Gateway under test
# ---------------------------------------------------------------------------

class Gateway:
    def __init__(self, binary, conf, workdir):
        self.binary, self.conf, self.workdir = binary, conf, workdir
        self.lines = []  # (t, line) from stderr, stamped on arrival
        self.proc = None
        self.rc = None

    def start(self, epoch, extra_env=None):
        # A gateway too old to fail closed falls back to built-in defaults (0.0.0.0:5060) when
        # it cannot read its conf (--before runs one); make sure it can, and that nothing
        # in it is the live port.
        if not os.path.isfile(self.conf):
            raise RuntimeError(f"conf {self.conf} missing: refusing to start a gateway")
        text = open(self.conf).read()
        port = re.search(r"^\s*sip_port\s*=\s*(\d+)", text, re.M)
        bind = re.search(r"^\s*bind_addr\s*=\s*(\S+)", text, re.M)
        if not port or int(port.group(1)) == LIVE_PORT or not bind or \
                not bind.group(1).startswith("127."):
            raise RuntimeError(f"{self.conf}: sip_port/bind_addr unsafe, refusing")
        self.t0 = epoch  # shared with the stubs, so their timestamps compare
        self.out = open(os.path.join(self.workdir, "gateway.stdout"), "w")
        env = dict(os.environ, **(extra_env or {}))  # an ASan build reports into the work dir (checked)
        env.setdefault("ASAN_OPTIONS", "halt_on_error=1:detect_leaks=0:log_path=" +
                       os.path.join(self.workdir, "asan"))
        self.proc = subprocess.Popen([self.binary, self.conf], stdout=self.out,
                                     stderr=subprocess.PIPE, text=True, bufsize=1,
                                     errors="replace", env=env)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        with open(os.path.join(self.workdir, "gateway.stderr"), "w") as log:
            for line in self.proc.stderr:
                t = now() - self.t0
                self.lines.append((t, line.rstrip("\n")))
                log.write(f"{t:8.2f} {line}")
                log.flush()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.rc = self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.rc = self.proc.wait()
        elif self.proc:
            self.rc = self.proc.returncode
        self.out.close()

    def grep(self, pattern, until=None):
        rx = re.compile(pattern)
        return [(t, line) for t, line in self.lines
                if rx.search(line) and (until is None or t < until)]


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

class Scenario:
    def __init__(self, name, secs, nodes, check=None, registrar="srv", conf=None,
                 table=None, desc="", ceiling=6, dns_fail=None, slow=False, resolv=None):
        self.name, self.secs, self.nodes, self.check = name, secs, nodes, check
        self.registrar, self.conf, self.table, self.desc = registrar, conf or {}, table, desc
        self.ceiling = ceiling  # REGISTERs (all nodes, and per node) in any 60 s
        self.dns_fail = dns_fail  # (mode, until): see DnsStub
        self.resolv = resolv  # s until the system's resolv.conf, empty at first, names the stub
        self.slow = slow  # only with --slow or by name (-k): too long for every CI run


def run_scenario(sc, index, binary, workroot, before=False, secs=None):
    """Runs one scenario; returns a context dict for the checks."""
    secs = secs or sc.secs
    net = f"127.77.{index}"
    gw_ip = f"{net}.1"
    ips = {"a": f"{net}.2", "b": f"{net}.3", "c": f"{net}.4", "l": "127.0.0.1"}
    lport = 5200 + index  # the 127.0.0.1 node (nameserver = none tests) is per scenario
    zone = {
        "_sip._udp.trunk.test": {"SRV": [(10, 10, NODE_PORT, "a.trunk.test"),
                                         (20, 10, NODE_PORT, "b.trunk.test"),
                                         (30, 10, NODE_PORT, "c.trunk.test")]},
        "a.trunk.test": {"A": [ips["a"]]},
        "b.trunk.test": {"CNAME": "b.alt.test"},   # as real SRV targets often are
        "b.alt.test": {"A": [ips["b"]]},
        "c.trunk.test": {"A": [ips["c"]]},
        "onlya.test": {"A": [ips["a"]]},
        "far.test": {"A": ["203.0.113.10"]},  # no way there from 127.77.x
    }
    work = tempfile.mkdtemp(prefix=f"regfo-{sc.name}-", dir=workroot)
    dns = DnsStub(gw_ip, DNS_PORT, zone, sc.dns_fail)
    nodes = {}
    for n, spec in sc.nodes.items():
        # 60 s is what the provider grants; a scenario can ask for something else.
        modes, grant = (spec, 60) if isinstance(spec, str) else spec
        port = lport if n == "l" else NODE_PORT
        assert port != LIVE_PORT
        nodes[n] = Node(n, ips[n], port, modes, grant)
    registrar = {
        "srv": "sip:trunk.test",
        "onlya": f"sip:onlya.test:{NODE_PORT}",
        "ip": f"sip:{ips['a']}:{NODE_PORT}",
        "nx": "sip:nx.test",
        "far": "sip:far.test:5081",
        "localhost": f"sip:localhost:{lport}",
    }[sc.registrar]
    conf = {
        "bind_addr": gw_ip, "sip_port": GW_PORT, "id_uri": "sip:gw@trunk.test",
        "register": "true", "registrar_uri": registrar, "realm": "*", "username": USER,
        "password": PASSWORD, "reg_timeout": 300, "uds_path": os.path.join(work, "gw.sock"),
        "nameserver": f"{gw_ip}:{DNS_PORT}", "log_level": 4, "app_log_level": 4,
        "aec": "false", "auto_answer": "true",
    }
    conf.update(sc.conf)
    resolv = os.path.join(work, "resolv.conf")
    if sc.resolv:
        conf["nameserver"] = None
        open(resolv, "w").close()
    if before:  # the original gateway: the provider's name resolves to the first node only
        conf["registrar_uri"] = f"sip:{ips['a']}:{NODE_PORT}"
    confpath = os.path.join(work, "gw.conf")
    with open(confpath, "w") as f:
        for k, v in conf.items():
            if v is not None:
                f.write(f"{k} = {v}\n")
    gw = Gateway(binary, confpath, work)
    # One epoch for every timestamp in the scenario, set before anything starts:
    # re-basing the stubs after the launch raced the first REGISTER under load.
    epoch = now()
    for t in [dns, *nodes.values()]:
        t.t0 = epoch
        t.start()
    gw.start(epoch, {"TEAPORT_SIP_TEST_RESOLV_CONF": resolv} if sc.resolv else {})
    if sc.resolv:
        time.sleep(sc.resolv)
        with open(resolv, "w") as f:
            f.write(f"nameserver {gw_ip}:{DNS_PORT}\n")
    time.sleep(secs - (sc.resolv or 0))
    end = now() - gw.t0
    gw.stop()
    for t in [dns, *nodes.values()]:
        t.stop()
    return dict(sc=sc, gw=gw, dns=dns, nodes=nodes, end=end, work=work, ips=ips,
                lport=lport, secs=secs)


# --- helpers for checks ------------------------------------------------------

def txns(ctx, node):
    return ctx["nodes"][node].txns(until=ctx["end"]) if node in ctx["nodes"] else []


def all_txns(ctx):
    out = []
    for n in ctx["nodes"]:
        out += [(e["t"], n) for e in txns(ctx, n)]
    return sorted(out)


def max_in_window(times, window=60.0):
    times = sorted(times)
    best, j = 0, 0
    for i in range(len(times)):
        while times[i] - times[j] >= window:
            j += 1
        best = max(best, i - j + 1)
    return best


def first(ctx, pattern):
    hits = ctx["gw"].grep(pattern, until=ctx["end"])
    return hits[0][0] if hits else None


class Checker:
    def __init__(self, ctx):
        self.ctx, self.fails, self.notes = ctx, [], []

    def ok(self, cond, what):
        (self.notes if cond else self.fails).append(what)

    def count(self, node, lo, hi):
        n = len(txns(self.ctx, node))
        self.ok(lo <= n <= hi, f"{node}: {n} REGISTERs (expected {lo}..{hi})")
        return n

    def via_lines(self, node, lo, hi):
        n = len(self.ctx["gw"].grep(rf"\[registrar\] registered via {node}[. ]", until=self.ctx["end"]))
        self.ok(lo <= n <= hi, f"'registered via {node}' logged {n}x (expected {lo}..{hi})")
        return n

    def registered_via(self, node, by):
        t = first(self.ctx, rf"\[registrar\] registered via {node}[. ]")
        self.ok(t is not None and t <= by,
                f"registered via {node} at {'never' if t is None else f'{t:.1f} s'} (by {by} s)")
        return t


def universal_checks(ctx, c):
    """Every scenario: the rate ceiling, the stated failover target is the actual one,
    no [reg] line was touched, and the gateway shut down cleanly."""
    times = [t for t, _ in all_txns(ctx)]
    per60 = max_in_window(times)
    ceiling = ctx["sc"].ceiling
    c.ok(per60 <= ceiling, f"rate: max {per60} REGISTERs in any 60 s (ceiling {ceiling})")
    for n in ctx["nodes"]:
        ts = [e["t"] for e in txns(ctx, n)]
        c.ok(max_in_window(ts) <= ceiling, f"rate: node {n} max {max_in_window(ts)} per 60 s")
    # "failover: ... next REGISTER in N s goes to name (ip:port)" must be where it went.
    by_addr = {nd.addr: n for n, nd in ctx["nodes"].items()}
    for t, line in ctx["gw"].grep(r"\[registrar\] failover: .* goes to .*\((\S+)\)$", ctx["end"]):
        target = re.search(r"goes to .*\((\S+)\)$", line).group(1)
        nxt = [(tt, n) for tt, n in all_txns(ctx) if tt > t]
        if not nxt:
            continue
        c.ok(by_addr.get(target) == nxt[0][1],
             f"stated target {target} at {t:.1f} s; next REGISTER went to {nxt[0][1]}")
    bad = [line for _, line in ctx["gw"].grep(r"\[reg\]")
           if not re.match(r"^\[reg\] (REGISTERED|unregistered) code=-?\d+", line)]
    c.ok(not bad, f"[reg] lines keep the CLI's format ({bad[:1]})")
    c.ok(not ctx["gw"].grep(r"\[registrar\] WARNING"), "no [registrar] WARNING")
    c.ok(ctx["gw"].rc == 0, f"gateway exit {ctx['gw'].rc} on SIGTERM")
    asan = [f for f in os.listdir(ctx["work"]) if f.startswith("asan")]
    c.ok(not asan, f"no AddressSanitizer report ({asan})")
    with open(os.path.join(ctx["work"], "gateway.stdout"), errors="replace") as f:
        leaked = [line.strip() for line in f if "Pool is not released" in line]
    c.ok(not leaked, f"no unreleased pools at shutdown ({leaked[:1]})")


def gaps_per_node(ctx, node):
    ts = [e["t"] for e in txns(ctx, node) if not e["auth"]]
    return [b - a for a, b in zip(ts, ts[1:])]


def check_incident(ctx, c):
    c.count("a", 1, 1)
    c.count("b", 2, 2)
    c.count("c", 0, 0)
    c.registered_via("b", 3)


def check_steady60(ctx, c):
    c.count("a", 7, 8)
    c.count("b", 0, 0)
    c.count("c", 0, 0)
    c.via_lines("a", 1, 1)   # once, not on each of the refreshes


def check_steady30(ctx, c):
    c.count("a", 10, 12)
    c.count("b", 0, 0)
    c.count("c", 0, 0)


def check_authfail(ctx, c):
    c.count("a", 2, 4)
    c.count("b", 0, 0)
    c.count("c", 0, 0)
    late = [e for e in txns(ctx, "a") if e["t"] > 10]
    c.ok(not late, f"no REGISTER after the auth failure ({len(late)} after 10 s)")
    refused_wait(ctx, c, 3600, 3960)  # it never worked: the password is probably wrong


def refused_wait(ctx, c, lo, hi):
    said = [int(re.search(r"in (\d+) s", line).group(1)) for _, line in
            ctx["gw"].grep(r"\[registrar\] refused \(\d+\); next REGISTER in \d+ s$", ctx["end"])]
    c.ok(len(said) == 1 and lo <= said[0] <= hi, f"stated retry {said} s ({lo}..{hi})")


def check_refused(lo, hi):
    def check(ctx, c):
        # Registered, then refused at the refresh: asked again, but not soon.
        c.registered_via("onlya", 3)
        c.count("a", 3, 3)
        refused_wait(ctx, c, lo, hi)
    return check


def check_no_binding(ctx, c):
    c.registered_via("onlya", 3)
    c.count("a", 4, 4)
    refused_wait(ctx, c, 300, 330)


def check_no_binding_mid(ctx, c):
    c.registered_via("c", 8)
    c.count("b", 2, 2)


def check_refused_after_503(ctx, c):
    # The failures before it do not count: 5 minutes, not longer.
    c.count("a", 2, 2)
    refused_wait(ctx, c, 300, 330)


def check_refused_recovers(ctx, c):
    got = txns(ctx, "a")
    c.ok(len(got) >= 5 and 300 <= got[3]["t"] - got[2]["t"] <= 332,
         f"asked again and registered: {[round(e['t']) for e in got]}")
    c.via_lines("onlya", 2, 2)  # at first, and after the refusal


def check_nat(ctx, c):
    # Whatever address the registrar saw, the Via is our own: see viaRewriteUse in gateway.cpp.
    c.registered_via("onlya", 5)
    vias = {e["via"].split()[1].split(";")[0] for e in txns(ctx, "a")}
    own = vias == {f"{ctx['ips']['a'].rsplit('.', 1)[0]}.1:{GW_PORT}"}
    c.ok(own and len(txns(ctx, "a")) >= 4, f"every Via is our own address: {vias}")


def check_resolv(ctx, c):
    T = ctx["sc"].resolv
    c.ok(not [x for x in all_txns(ctx) if x[0] < T], "no REGISTER without a nameserver")
    # a retry interval, and the machine's own resolver may have been slow until then
    c.registered_via("a", T + 75)


def check_no_route(ctx, c):
    # The send fails here: no node is held off for it, and the retries stay short.
    fails = ctx["gw"].grep(r"\[reg\] unregistered code=503", ctx["end"])
    said = [int(re.search(UNSENT_RE, line).group(2)) for _, line in
            ctx["gw"].grep(UNSENT_RE, ctx["end"])]
    c.ok(len(said) == len(fails) >= 3 and said[0] <= 10 and max(said) <= 30,
         f"{len(fails)} failed sends, retries stated after {said} s")
    c.ok(not ctx["gw"].grep(r"held off for \d", ctx["end"]), "nothing is held off")


def check_digest(algorithms):
    def check(ctx, c):
        a = ctx["nodes"]["a"]
        c.count("a", 1, 2)
        c.count("b", 0, 0)
        c.ok(a.used and set(a.used) <= set(algorithms),
             f"registered with a correct digest ({a.used})")
        c.registered_via("a", 5)
    return check


def check_no_digest(ctx, c):
    c.count("a", 1, 1)
    c.count("b", 0, 0)
    c.count("c", 0, 0)
    c.ok(not any(e["auth"] for e in txns(ctx, "a")), "no digest was sent")


def check_authfail_mid(ctx, c):
    c.count("a", 1, 1)
    c.count("b", 2, 4)
    c.count("c", 0, 0)
    late = [x for x in all_txns(ctx) if x[0] > 10]
    c.ok(not late, f"nothing sent between 10 s and {ctx['end']:.0f} s ({len(late)})")


def check_ra_short(ctx, c):
    # Rounds of one REGISTER per node, 60 s then 120 s apart, however short the
    # Retry-After: 0, ~63, ~186 s in a 200 s run.
    total = len(all_txns(ctx))
    c.ok(total <= 9, f"{total} REGISTERs in {ctx['end']:.0f} s (ceiling 9: three rounds)")
    early = [x for x in all_txns(ctx) if x[0] < 5]
    c.ok([n for _, n in early] == ["a", "b", "c"], f"first round a,b,c: {[n for _, n in early]}")
    for n in "abc":
        g = gaps_per_node(ctx, n)
        want = [58, 118][:len(g)]
        c.ok(len(g) <= 2 and all(x >= w for x, w in zip(g, want)),
             f"{n}: re-asked after {['%.0f' % x for x in g]} s (>= 60 s, then >= 120 s)")


def check_no_ra_all(ctx, c):
    got = all_txns(ctx)
    c.ok([n for _, n in got] == ["a", "b", "c"] and got[-1][0] < 5,
         f"one round a,b,c in 5 s, then quiet: {[(n, round(t, 1)) for t, n in got]}")


def check_held_mixed(ctx, c):
    ta = [e["t"] for e in txns(ctx, "a")]
    c.ok(len(ta) == 2 and 58 <= ta[1] <= 70,
         f"a re-asked at {['%.1f' % t for t in ta]} (2nd expected 58..70 s, not 3600 s)")
    c.count("b", 1, 1)
    c.count("c", 1, 1)


def check_fallback403(ctx, c):
    c.count("a", 1, 1)
    c.count("b", 1, 1)
    c.count("c", 2, 2)
    c.registered_via("c", 8)


def check_silent(ctx, c):
    c.count("a", 1, 1)
    retrans = [e for e in ctx["nodes"]["a"].events if e["retrans"]]
    c.ok(len(retrans) <= 11, f"a: {len(retrans)} retransmissions of the one REGISTER")
    c.count("b", 2, 2)
    c.registered_via("b", 40)


def check_sticky(ctx, c):
    # a is held off until 60 s; b's refreshes at ~56 s and ~111 s must stay on b.
    c.count("a", 1, 1)
    c.count("c", 0, 0)
    c.count("b", 6, 6)
    c.via_lines("b", 1, 1)   # the refreshes on b do not repeat it


def check_single_nora(ctx, c):
    ta = [e["t"] for e in txns(ctx, "a") if not e["auth"]]
    c.ok(len(ta) >= 2 and 1.5 <= ta[1] - ta[0] <= 11,
         f"quick retry after {'-' if len(ta) < 2 else '%.1f' % (ta[1] - ta[0])} s (2..10 s)")
    c.registered_via("onlya", 13)


def check_relog(ctx, c):
    # registered, a refresh refused, recovered on the SAME node, then refreshed again:
    # the recovery is logged, the plain refreshes are not.
    c.via_lines("onlya", 2, 2)
    c.count("a", 5, 9)


# Every flat retry stated in the run, for the jitter check in main(): one scenario has too
# few, and three equal draws from 15..30 s come up by chance.
FLAT_RETRIES = []
UNSENT_RE = (r"\[registrar\] (registrar name did not resolve|registrar lookup timed out|"
             r"REGISTER could not be sent); next REGISTER in (\d+) s.*\(no REGISTER was sent\)$")


def unsent_retries(ctx, c, until, first_quick=True, lookup=1.5):
    """The retries after failures that sent nothing, up to `until` s: the first a
    quick 2-10 s one, every later one a flat 15-30 s, never the 60/120/240 s rounds.
    `lookup`: how long a failing lookup itself may take (a silent nameserver costs
    PJLIB-UTIL's ~14 s of retransmissions). Returns the failure times ([reg] lines)."""
    fails = [t for t, _ in ctx["gw"].grep(r"\[reg\] unregistered code=(502|408)", until)]
    said = [int(re.search(UNSENT_RE, line).group(2)) for _, line in ctx["gw"].grep(UNSENT_RE, until)]
    c.ok(len(said) == len(fails) and len(said) >= 2,
         f"{len(fails)} failures before {until:.0f} s, {len(said)} 'no REGISTER was sent' "
         f"retry lines")
    want = [(2, 10)] + [(15, 30)] * (len(said) - 1) if first_quick else [(15, 30)] * len(said)
    c.ok(all(lo <= n <= hi for n, (lo, hi) in zip(said, want)),
         f"stated retries {said} s (2..10 first, then 15..30 flat)")
    gaps = [b - a for a, b in zip(fails, fails[1:])]
    c.ok(all(g <= hi + lookup for g, (_, hi) in zip(gaps, want)),
         f"actual gaps {['%.1f' % g for g in gaps]} s: no growth past the stated interval")
    FLAT_RETRIES.extend(said[1:] if first_quick else said)
    return fails


def check_nxdomain(ctx, c):
    # A name that never resolves: the quick retry, then flat 15..30 s -- not 60, 120 ...
    fails = unsent_retries(ctx, c, ctx["end"])
    c.ok(len(fails) >= 3, f"{len(fails)} attempts in {ctx['end']:.0f} s (>= 3: no 60 s wait)")


def check_dns_outage(ctx, c):
    # the resolver fails until T (a boot with no network yet), then
    # answers. Nothing reaches a node while it fails; the retries stay flat; the
    # registration follows within one retry interval (plus ~1 s) once it answers.
    T = ctx["sc"].dns_fail[1]
    early = [(round(t, 1), n) for t, n in all_txns(ctx) if t < T]
    c.ok(not early, f"no REGISTER reached a node while DNS failed: {early}")
    c.ok(len(ctx["dns"].failed) > 0, f"{len(ctx['dns'].failed)} queries failed by the stub")
    silent = ctx["sc"].dns_fail[0] == "drop"
    # PJLIB-UTIL's ~14 s of retransmissions, and more on a loaded machine
    lookup = 20 if silent else 1.5
    # (a lookup that failed just before T ends after it)
    fails = unsent_retries(ctx, c, T + lookup, lookup=lookup)
    c.ok(len(fails) >= (3 if silent else 4), f"{len(fails)} attempts in the {T:.0f} s outage")
    late = [t for t in fails if t >= T + lookup + 1]
    c.ok(not late, f"no unsent failure after DNS came back ({['%.1f' % t for t in late]})")
    # One retry interval (30 s) plus about 1 s; a silent nameserver adds the lookup
    # that was already waiting on it when DNS came back.
    c.registered_via("a", T + 31 + (lookup if silent else 0))
    c.count("a", 2, 6)


def check_dns_silent_short(ctx, c):
    # The nameserver drops queries until 16 s, so the first lookup runs out its
    # retransmissions (~14 s) and PJLIB-UTIL marks it bad. pjlib's 60 s bad-nameserver
    # time would fail every lookup until ~74 s; capped at 10 s, a retry probes it again
    # and the registration follows by ~54 s.
    T = ctx["sc"].dns_fail[1]
    c.ok(not [x for x in all_txns(ctx) if x[0] < T], "no REGISTER while DNS was silent")
    c.registered_via("a", 61)


def check_dns_then_single(ctx, c):
    # The outage must not count as failures: once DNS answers, a single-node registrar
    # whose first answer is a 503 without Retry-After gets pjsua's quick 2-10 s retry
    # (a first failure), not the 60 s round floor.
    T = ctx["sc"].dns_fail[1]
    c.ok(not [x for x in all_txns(ctx) if x[0] < T], "no REGISTER while DNS failed")
    c.ok(bool(ctx["gw"].grep(r"\[registrar\] next REGISTER in \d+ s \(quick retry: no other "
                             r"registrar address", ctx["end"])),
         "the 503 after the outage got the quick retry")
    c.registered_via("onlya", T + 31 + 11)


def check_dns_held_backstop(ctx, c):
    # Every node 503 Retry-After 900, so after round 1 the next REGISTER is pjsua's
    # 300 s timer. DNS fails around it: the unsent retry must not send to a node that
    # is held off for another 600 s, and must not announce a time it will not keep
    # (it leaves the retry to pjsua's timer, ~600 s, past the end of the run).
    got = all_txns(ctx)
    c.ok(len(got) == 3 and got[-1][0] < 5,
         f"only round 1 (a, b, c in 5 s): {[(n, round(t, 1)) for t, n in got]}")
    s, u = ctx["sc"].dns_fail[1], ctx["sc"].dns_fail[2]
    fails = [t for t, _ in ctx["gw"].grep(r"\[reg\] unregistered code=502", ctx["end"]) if t > 100]
    c.ok(len(fails) >= 1 and all(s <= t < u + 2 for t in fails),
         f"pjsua's backstop REGISTER failed to resolve in the outage: {['%.1f' % t for t in fails]}")
    left = ctx["gw"].grep(r"\[registrar\] registrar name did not resolve; next REGISTER in about "
                          r"300 s \(pjsua's retry interval; no REGISTER was sent\)$", ctx["end"])
    c.ok(len(left) == len(fails), f"left to pjsua's timer {len(left)}x for {len(fails)} failures")
    bad = [line for _, line in ctx["gw"].grep(r"next REGISTER in [3-9]\d\d s", ctx["end"])]
    c.ok(not bad, f"no retry announced past pjsua's timer: {bad[:1]}")


def check_dns_then_rounds(ctx, c):
    # The outage must not have advanced the rounds: once DNS answers, a cluster that
    # answers 503 gets round 1 (a, b, c), then round 2 60 s later (not 240 or 300 s).
    T = ctx["sc"].dns_fail[1]
    got = all_txns(ctx)
    c.ok(not [x for x in got if x[0] < T], "no REGISTER while DNS failed")
    r1 = [x for x in got if x[0] < T + 36]
    c.ok([n for _, n in r1] == ["a", "b", "c"], f"round 1 a,b,c after the outage: "
         f"{[(n, round(t, 1)) for t, n in r1]}")
    r2 = [x for x in got if x[0] >= T + 36]
    ok2 = r1 and [n for _, n in r2][:3] == ["a", "b", "c"] and 58 <= r2[0][0] - r1[0][0] <= 72
    c.ok(ok2, f"round 2 a,b,c 60 s after round 1 (58..72 s): "
         f"{[(n, round(t, 1)) for t, n in r2]}")


def check_ip(ctx, c):
    c.count("a", 2, 2)
    c.count("b", 0, 0)
    c.ok(not ctx["dns"].queries, f"{len(ctx['dns'].queries)} DNS queries for an IP registrar")


def check_none(ctx, c):
    c.count("l", 2, 2)
    c.ok(not ctx["dns"].queries, f"nameserver = none: {len(ctx['dns'].queries)} DNS queries")
    c.registered_via("localhost", 5)


OK3 = {"a": "ok", "b": "ok", "c": "ok"}
SCENARIOS = [
    Scenario("incident", 20, {"a": "503:120", "b": "ok", "c": "ok"}, check_incident,
             table="primary 503 Retry-After 120, others OK"),
    Scenario("steady60", 190, {"a": ("ok", 60), "b": "ok", "c": "ok"}, check_steady60,
             table="steady state, 60 s granted"),
    Scenario("steady30", 130, {"a": ("ok", 30), "b": "ok", "c": "ok"}, check_steady30,
             table="steady state, 30 s granted"),
    Scenario("authfail", 60, {"a": "authfail", "b": "ok", "c": "ok"}, check_authfail,
             table="failed digest auth (wrong password)"),
    Scenario("sha256", 10, {"a": "sha256", "b": "ok", "c": "ok"}, check_digest(["SHA-256"]),
             desc="the registrar offers only SHA-256"),
    Scenario("sha256-md5", 10, {"a": "sha256-md5", "b": "ok", "c": "ok"},
             check_digest(["SHA-256"]), desc="the registrar offers both, SHA-256 first"),
    Scenario("no-digest", 60, {"a": "sha512-256", "b": "ok", "c": "ok"}, check_no_digest,
             desc="the registrar offers only a digest the gateway cannot compute"),
    Scenario("authfail-mid", 90, {"a": "503:3600", "b": "authfail", "c": "ok"},
             check_authfail_mid, desc="auth fails on the node we failed over to"),
    Scenario("ra1", 200, {"a": "503:1", "b": "503:1", "c": "503:1"}, check_ra_short,
             table="every node 503 Retry-After 1"),
    Scenario("ra0", 200, {"a": "503:0", "b": "503:0", "c": "503:0"}, check_ra_short),
    Scenario("ra120-all", 100, {"a": "503:120", "b": "503:120", "c": "503:120"}, None,
             table="every node 503 Retry-After 120"),
    Scenario("nora-all", 120, {"a": "503", "b": "503", "c": "503"}, check_no_ra_all,
             table="every node 503, no Retry-After"),
    Scenario("held-mixed", 90, {"a": "503:10", "b": "503:3600", "c": "503:3600"},
             check_held_mixed, desc="retry follows the soonest hold, not the latest RA"),
    Scenario("fallback403", 40, {"a": "503:3600", "b": "403", "c": "ok"}, check_fallback403),
    Scenario("silent", 70, {"a": "drop", "b": "ok", "c": "ok"}, check_silent,
             table="primary silent, others OK"),
    Scenario("sticky", 150, {"a": "503:30,ok", "b": ("ok", 60), "c": "ok"}, check_sticky,
             desc="refreshes stay on the node that accepted us"),
    Scenario("single-nora", 25, {"a": "503,ok"}, check_single_nora, registrar="onlya"),
    Scenario("relog", 125, {"a": ("ok,503,ok", 60)}, check_relog, registrar="onlya",
             desc="'registered via' once per node, and again after a recovery"),
    Scenario("nxdomain", 60, {}, check_nxdomain, registrar="nx",
             desc="a name that never resolves: flat retries, nothing sent"),
    Scenario("dns-servfail", 150, OK3, check_dns_outage, dns_fail=("servfail", 100),
             desc="resolver SERVFAILs for 100 s, then answers"),
    Scenario("dns-silent", 150, OK3, check_dns_outage, dns_fail=("drop", 90),
             desc="resolver silent for 90 s, then answers"),
    Scenario("dns-silent-short", 75, OK3, check_dns_silent_short, dns_fail=("drop", 16),
             desc="silent nameserver until 16 s: tried again within 10 s, not 60"),
    Scenario("dns-then-single", 120, {"a": "503,ok"}, check_dns_then_single, registrar="onlya",
             dns_fail=("servfail", 40), desc="an outage is not a failure streak"),
    Scenario("dns-held-backstop", 360, {"a": "503:900", "b": "503:900", "c": "503:900"},
             check_dns_held_backstop, dns_fail=("servfail", 290, 320), slow=True,
             desc="DNS fails at pjsua's 300 s retry while every node is held off (--slow)"),
    Scenario("dns-then-ra1", 180, {"a": "503:1", "b": "503:1", "c": "503:1"},
             check_dns_then_rounds, dns_fail=("servfail", 60),
             desc="rounds start at 1 after a DNS outage"),
    Scenario("refused", 45, {"a": ("ok,403,ok", 30)}, check_refused(300, 330),
             registrar="onlya", desc="a refusal after registering: asked again after 5 min"),
    Scenario("refused-ra", 45, {"a": ("ok,403:900,ok", 30)}, check_refused(900, 990),
             registrar="onlya", desc="...or after its Retry-After"),
    Scenario("refused-plain", 45, {"a": ("ok,403,ok", 30)}, check_refused(300, 330),
             registrar="onlya", conf={"reg_failover": "false"}, desc="...without failover too"),
    Scenario("no-binding", 45, {"a": ("ok,ok0,ok", 30)}, check_no_binding,
             registrar="onlya", desc="a 200 that grants no time: asked again after 5 min"),
    Scenario("no-binding-mid", 30, {"a": "503:3600", "b": "ok0", "c": "ok"},
             check_no_binding_mid, desc="...or, in a failover, the next node is"),
    Scenario("refused-after-503", 90, {"a": "503:1,403,ok"}, check_refused_after_503,
             registrar="onlya", desc="outages do not lengthen the wait after a refusal"),
    Scenario("refused-recovers", 370, {"a": ("ok,403,ok", 30)}, check_refused_recovers,
             registrar="onlya", slow=True, ceiling=6, desc="...and registered again (--slow)"),
    Scenario("refused-plain-recovers", 370, {"a": ("ok,403,ok", 30)}, check_refused_recovers,
             registrar="onlya", conf={"reg_failover": "false"}, slow=True,
             desc="...without failover too (--slow)"),
    Scenario("nat-via", 70, {"a": ("nat", 30)}, check_nat, registrar="onlya",
             desc="behind a NAT, Via stays our own address"),
    Scenario("resolv-conf", 90, OK3, check_resolv, resolv=12,
             desc="the system's nameserver appears 12 s after the start"),
    Scenario("no-route", 75, {}, check_no_route, registrar="far",
             desc="the REGISTER cannot be sent: no route"),
    Scenario("ip-registrar", 15, {"a": "ok", "b": "ok"}, check_ip, registrar="ip"),
    Scenario("nameserver-none", 15, {"l": "ok"}, check_none, registrar="localhost",
             conf={"nameserver": "none"}),
]


def run_many(jobs):
    results = [None] * len(jobs)

    def go(i, fn):
        try:
            results[i] = fn()
        except Exception as e:  # noqa: BLE001 - reported as a failure below
            results[i] = e

    threads = [threading.Thread(target=go, args=(i, fn)) for i, fn in enumerate(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("-b", "--bin", default=os.path.join(here, "..", "build", "teaport-sip"))
    ap.add_argument("-k", "--only", help="comma-separated scenario names")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--table", type=int, metavar="SECS",
                    help="before/after REGISTER rates over SECS (needs --before)")
    ap.add_argument("--before", help="pre-failover gateway binary for --table")
    ap.add_argument("--keep", action="store_true", help="keep the per-scenario work dirs")
    ap.add_argument("--slow", action="store_true",
                    help="also run the slow scenarios (over 200 s each; named ones always run)")
    args = ap.parse_args()

    if args.list:
        for sc in SCENARIOS:
            print(f"{sc.name:17} {sc.secs:4d} s  {sc.table or sc.desc}")
        return 0
    binary = os.path.abspath(args.bin)
    if not os.access(binary, os.X_OK):
        sys.exit(f"no gateway binary at {binary}")
    workroot = tempfile.mkdtemp(prefix="regfo-")

    if args.table:
        if not args.before:
            sys.exit("--table needs --before OLD_BINARY")
        rows = [sc for sc in SCENARIOS if sc.table]
        jobs = []
        for i, sc in enumerate(rows):
            jobs.append(lambda sc=sc, i=i: run_scenario(sc, 100 + i, os.path.abspath(args.before),
                                                        workroot, before=True, secs=args.table))
            jobs.append(lambda sc=sc, i=i: run_scenario(sc, 150 + i, binary, workroot,
                                                        secs=args.table))
        res = run_many(jobs)
        print(f"\nREGISTER requests sent (all nodes), {args.table} s per run\n")
        print("| scenario | before: registered | before: 1st min | before: /min, last 5 min | "
              "after: registered | after: 1st min | after: /min, last 5 min | after: max in any 60 s |")
        print("|---|---|---|---|---|---|---|---|")
        for k, sc in enumerate(rows):
            cells = []
            for ctx in (res[2 * k], res[2 * k + 1]):
                if isinstance(ctx, Exception):
                    cells += [f"error: {ctx}", "", "", ""]
                    continue
                ts = [t for t, _ in all_txns(ctx)]
                first_min = len([t for t in ts if t < 60])
                # The settled rate: the last 5 minutes of the run (or all after the first).
                since = max(60.0, ctx["end"] - 300.0)
                rest = len([t for t in ts if t >= since]) / max((ctx["end"] - since) / 60, 1e-9)
                reg = first(ctx, r"\[reg\] REGISTERED code=2")
                cells += ["no" if reg is None else f"{reg:.0f} s", str(first_min),
                          f"{rest:.2f}", str(max_in_window(ts))]
            print(f"| {sc.table} | {cells[0]} | {cells[1]} | {cells[2]} | {cells[4]} | "
                  f"{cells[5]} | {cells[6]} | {cells[7]} |")
        return 0

    pick = [sc for sc in SCENARIOS
            if (sc.name in args.only.split(",") if args.only else (args.slow or not sc.slow))]
    print(f"running {len(pick)} scenarios in parallel (longest {max(s.secs for s in pick)} s) "
          f"against {binary}", flush=True)
    res = run_many([lambda sc=sc, i=i: run_scenario(sc, i + 1, binary, workroot)
                    for i, sc in enumerate(pick)])
    failed = 0
    for sc, ctx in zip(pick, res):
        if isinstance(ctx, Exception):
            print(f"FAIL {sc.name}: {ctx}")
            failed += 1
            continue
        c = Checker(ctx)
        if sc.check:
            sc.check(ctx, c)
        universal_checks(ctx, c)
        counts = " ".join(f"{n}={len(txns(ctx, n))}" for n in sorted(ctx["nodes"]))
        per60 = max_in_window([t for t, _ in all_txns(ctx)])
        status = "PASS" if not c.fails else "FAIL"
        print(f"{status} {sc.name:16} {counts:18} max/60s={per60}  ({sc.table or sc.desc})")
        for f in c.fails:
            print(f"     x {f}")
        if c.fails:
            failed += 1
            for f in sorted(os.listdir(ctx["work"])):
                if f.startswith("asan"):
                    with open(os.path.join(ctx["work"], f), errors="replace") as fh:
                        for line in fh.read().splitlines()[:40]:
                            print(f"       {line}")
            for t, line in ctx["gw"].lines:
                if re.search(r"\[(reg|registrar|dns)\]", line):
                    print(f"       {t:7.2f} {line}")
            for n, nd in ctx["nodes"].items():
                for e in nd.events:
                    print(f"       {e['t']:7.2f} node {n}: {e['action']} auth={e['auth']}")
    if len(FLAT_RETRIES) >= 6 and len(set(FLAT_RETRIES)) == 1:
        print(f"FAIL the flat retries are not jittered: {FLAT_RETRIES}")
        failed += 1
    if not args.keep and not failed:
        import shutil
        shutil.rmtree(workroot, ignore_errors=True)
    else:
        print(f"work dirs kept under {workroot}")
    print(f"{len(pick)} scenarios, {failed} failures")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
