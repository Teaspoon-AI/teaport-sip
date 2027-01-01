#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""The trunk credentials go only to the trunk.

pjsua puts the account's credentials on the dialog of every incoming call, so a 401/407
to anything the gateway sends inside a call (its BYE, a session-timer refresh) used to be
answered with the trunk account's digest, wherever the call came from: a caller who got
an answered call (straight to the SIP port, or with an INVITE forged from a trunk address
whose Contact or Record-Route names the caller) chose the realm and the nonce and got an
offline MD5 attack on the trunk password. The gateway now answers an in-dialog challenge
only when the challenged request went to a trunk address (the registrar's addresses, plus
sip_source_allow) and the call's INVITE came from one, in every sip_source_filter mode; where the challenge came from is
logged, not checked.

Every address is a 127.34.x.x loopback address (Linux answers for all of 127/8). The
trunk is 127.34.0.2 (sip_source_allow) and the registrar 127.34.8.1 (which challenges
every REGISTER); a direct caller is 127.34.1.1, the attacker's listener 127.34.6.6. The
attacker answers every request without credentials 401 (or 407) with its own realm and
nonce, and anything with credentials 200. Each gateway runs at log_level 4, so pjsua's
trace shows every request the gateway sends, in full.

  1. off, log, enforce (one gateway each): REGISTER authenticates (control). Then
     calls, each answered by the brain and hung up by it, so the gateway sends the BYE:
       direct call, Contact at the attacker, 401 and then 407 (off and log only: enforce
         drops a direct caller's INVITE);
       direct call whose Record-Route names the trunk, so the BYE goes to the trunk, which
         challenges it: not answered (off and log only);
       INVITE from the trunk address (forged, as UDP permits), Contact at the attacker,
         401;
       the same, but the attacker sends its 401 from the trunk address (it has seen the
         BYE, so it can forge the answer: the challenge's source alone proves nothing);
       INVITE from the trunk address whose Contact is the trunk but whose Record-Route
         names the attacker, so the BYE goes to the attacker, 401;
       control: a trunk call whose Contact is on no list and whose Record-Route names the
         trunk (an SBC that hands over an inner Contact), the BYE challenged: answered;
       controls: a trunk call whose BYE the trunk answers 200, and trunk calls whose BYE
         the trunk challenges 401 and 407 (realm trunk.test): answered, once, with the
         credentials, to the trunk, and the trunk's 200 ends it; the same 401 sent from
         another provider address (127.34.0.3, on no list: an SBC that answers from
         elsewhere): answered, and its line says the source is not a trunk address; and a
         call from the registrar's own address (learned, not configured), challenged:
         answered.
     Pass: the attacker never receives a request with Authorization/Proxy-Authorization
     (and did receive and challenge every BYE); in pjsua's trace no request but a
     REGISTER to the registrar and the challenged BYEs to the trunk carries credentials;
     every refusal has one `[auth]` line with the status, method, realm and the
     addresses, and no `[auth]` line names the username, a nonce or a user part; the
     last-resort egress guard never had to block anything (the challenge decision did
     the work); the brain hears `disconnected` for every call.
  2. realm (log): realm = trunk.test in the conf. The trunk challenges a BYE with realm
     elsewhere.test: not answered; with trunk.test: answered; with six digest headers:
     answered, and the line names four realms and "+2 more".
  3. shutdown (log, three gateways): a call is up when the gateway gets SIGTERM, and its
     far end answers the BYE 401 a second later. The trunk's: the gateway waits for the
     BYE (up to 3 s) before it removes the account, so it is answered, to the trunk. The
     attacker's: refused, with its line. The attacker's again with the wait cut to nothing
     (TEAPORT_SIP_TEST_BYE_WAIT_MS), so it lands after the account is gone and pjsua
     answers from the call's own auth session, which has no credentials: not answered.
     The un-REGISTER authenticates each time.
  4. timer (log): a direct caller asks for session timers with the gateway as refresher
     (Session-Expires: 90;refresher=uas); 45 s in, the gateway's refresh (UPDATE or
     re-INVITE) goes to the attacker's Contact, which challenges it: not answered, and
     the call stays up until the caller hangs up.

Every gateway must exit 0 on SIGTERM with no sanitizer report. The refusals for an
unknown transaction or destination (trunk_auth.cpp) are not reachable from here: pjsip
hands every in-dialog challenge over with the client transaction that sent the request.
On main, rounds 1, 3 and 4 fail (the attacker receives the trunk user's digest for its own nonce); round 2 fails
too (the other realm is refused, but without an `[auth]` line). About 1 min 30 s.

  python3 test/bye_auth.py [-b build/teaport-sip] [-k ROUND[,ROUND]] [--keep]

Never touches :5060 or a live config: it writes its own confs. Stdlib only.
"""
import argparse
import os
import re
import select
import shutil
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Brain, Checks  # noqa: E402
from registrar_failover import Node  # noqa: E402
from ring_before_answer import h, parse, rand_token, status  # noqa: E402
from source_allowlist import Gateway, base_conf  # noqa: E402

TRUNK = "127.34.0.2"       # sip_source_allow: the trunk's address
REGISTRAR = "127.34.8.1"   # registrar_uri
CALLER = "127.34.1.1"      # a direct caller, on no list
ATTACKER = "127.34.6.6"    # where the attacker listens (Contact, Record-Route)
USER, PASSWORD = "trunkuser-ba34", "s3cret-ba34-pw"
ATTACK_REALM, ATTACK_NONCE = "sbc.example", "attackernonce34"
TRUNK_REALM, TRUNK_NONCE = "trunk.test", "trunknonce34"
AUTH_RE = re.compile(r"(?im)^(proxy-)?authorization\s*:")
OTHER = "127.34.0.3"       # another provider address, on no list (an SBC answering from it)
PORTS = {"off": 5134, "log": 5135, "enforce": 5136, "realm": 5137, "shutdown": 5138,
         "timer": 5139, "shutdown-late": 5140, "shutdown-attacker": 5141}


def is_request(start):
    return not start.startswith("SIP/2.0")


def response(req_hdrs, code, reason, extra=()):
    lines = [f"SIP/2.0 {code} {reason}"] + [f"Via: {v}" for v in req_hdrs.get("via", [])]
    to = h(req_hdrs, "to")
    if ";tag=" not in to:
        to += ";tag=" + rand_token(6)
    lines += [f"From: {h(req_hdrs, 'from')}", f"To: {to}", f"Call-ID: {h(req_hdrs, 'call-id')}",
              f"CSeq: {h(req_hdrs, 'cseq')}"]
    lines += list(extra)
    lines += ["Content-Length: 0", "", ""]
    return "\r\n".join(lines)


def challenge(req_hdrs, code, realm, nonce, copies=1):
    hdr = "WWW-Authenticate" if code == 401 else "Proxy-Authenticate"
    reason = "Unauthorized" if code == 401 else "Proxy Authentication Required"
    return response(req_hdrs, code, reason,
                    [f'{hdr}: Digest realm="{realm}", nonce="{nonce}{i or ""}", qop="auth", '
                     'algorithm=MD5' for i in range(copies)])


class Peer(threading.Thread):
    """A UDP socket on one address that records every request it receives and answers it
    by the policy for its Call-ID:
      "200"          200 OK
      "401"/"407"    a challenge (realm/nonce from the policy) unless the request carries
                     credentials, then 200
      "forge401"     the challenge, sent from the `forger` Peer instead of this socket
      "delay401"     the challenge, `delay` seconds later
    Responses are queued for whoever waits on them (wait_response)."""

    def __init__(self, ip):
        super().__init__(daemon=True)
        self.ip = ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, 0))
        self.port = self.sock.getsockname()[1]
        self.requests = []   # (call-id, start, headers, raw text)
        self.responses = []  # (start, headers, body)
        self.policy = {}     # call-id -> dict(mode=..., realm=..., nonce=..., forger=..., delay=...)
        self.cv = threading.Condition()
        self.running = True
        self.start()

    def run(self):
        while self.running:
            try:
                r, _, _ = select.select([self.sock], [], [], 0.05)
            except (OSError, ValueError):
                return
            if not r:
                continue
            try:
                data, src = self.sock.recvfrom(65535)
            except OSError:
                return
            start, hdrs, body = parse(data)
            if not is_request(start):
                with self.cv:
                    self.responses.append((start, hdrs, body))
                    self.cv.notify_all()
                continue
            cid = h(hdrs, "call-id")
            text = data.decode("utf-8", "replace")
            with self.cv:
                self.requests.append((cid, start, hdrs, text))
                self.cv.notify_all()
            if start.startswith("ACK "):
                continue
            p = self.policy.get(cid, {"mode": "200"})
            mode = p["mode"]
            if mode == "200" or AUTH_RE.search(text):
                self.sendto(response(hdrs, 200, "OK"), src)
                continue
            code = 407 if mode == "407" else 401
            chal = challenge(hdrs, code, p.get("realm", ATTACK_REALM),
                             p.get("nonce", ATTACK_NONCE), p.get("copies", 1))
            if mode == "forge401":
                p["forger"].sendto(chal, src)
            elif mode == "delay401":
                threading.Timer(p["delay"], self.sendto, (chal, src)).start()
            else:
                self.sendto(chal, src)

    def sendto(self, text, dst):
        try:
            self.sock.sendto(text.encode() if isinstance(text, str) else text, dst)
        except OSError:
            pass

    def wait_response(self, cid, pred, timeout):
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                for m in self.responses:
                    if h(m[1], "call-id") == cid and pred(m):
                        return m
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(left)

    def wait_request(self, cid, pred, timeout):
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                for r in self.requests:
                    if r[0] == cid and pred(r):
                        return r
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(left)

    def got(self, cid):
        with self.cv:
            return [r for r in self.requests if r[0] == cid]

    def close(self):
        self.running = False
        self.sock.close()


def sdp(ip):
    return ("v=0\r\no=- 3434 1 IN IP4 {0}\r\ns=ba34\r\nc=IN IP4 {0}\r\nt=0 0\r\n"
            "m=audio 49172 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").format(ip)


def invite(src, target, cid, contact, record_route=None, extra=""):
    """An INVITE from `src` (a Peer) whose Contact (and Record-Route) are the given Peers."""
    ruri = f"sip:svc@{target[0]}:{target[1]}"
    body = sdp(src.ip)
    lines = [f"INVITE {ruri} SIP/2.0",
             f"Via: SIP/2.0/UDP {src.ip}:{src.port};branch=z9hG4bK{rand_token()};rport",
             "Max-Forwards: 70", f"From: <sip:caller-ba34@{src.ip}>;tag={rand_token(8)}",
             f"To: <{ruri}>", f"Call-ID: {cid}", "CSeq: 1 INVITE",
             f"Contact: <sip:contact-ba34@{contact.ip}:{contact.port}>"]
    if record_route:
        lines.append(f"Record-Route: <sip:{record_route.ip}:{record_route.port};lr>")
    text = "\r\n".join(lines) + "\r\n" + extra
    return text + f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}"


def ack(src, target, ok):
    """The ACK of the 200 `ok` (straight to the gateway: it checks no route on an ACK)."""
    m = re.search(r"<([^>]+)>", h(ok[1], "contact"))
    lines = [f"ACK {m.group(1) if m else 'sip:svc@%s:%d' % target} SIP/2.0",
             f"Via: SIP/2.0/UDP {src.ip}:{src.port};branch=z9hG4bK{rand_token()};rport",
             "Max-Forwards: 70", f"From: {h(ok[1], 'from')}", f"To: {h(ok[1], 'to')}",
             f"Call-ID: {h(ok[1], 'call-id')}", "CSeq: 1 ACK", "Content-Length: 0", "", ""]
    src.sendto("\r\n".join(lines), target)


def bye_from(src, target, ok):
    m = re.search(r"<([^>]+)>", h(ok[1], "contact"))
    lines = [f"BYE {m.group(1) if m else 'sip:svc@%s:%d' % target} SIP/2.0",
             f"Via: SIP/2.0/UDP {src.ip}:{src.port};branch=z9hG4bK{rand_token()};rport",
             "Max-Forwards: 70", f"From: {h(ok[1], 'from')}", f"To: {h(ok[1], 'to')}",
             f"Call-ID: {h(ok[1], 'call-id')}", "CSeq: 2 BYE", "Content-Length: 0", "", ""]
    src.sendto("\r\n".join(lines), target)


def up_call(gw, brain, src, cid, contact, record_route=None, extra="", label="", check=None):
    """INVITE from `src`; the brain answers it; ACK. Returns the 200 or None."""
    src.sendto(invite(src, gw.target, cid, contact, record_route, extra), gw.target)
    ring = src.wait_response(cid, lambda m: status(m) in (180,) or (status(m) or 0) >= 300, 5)
    inc = brain.wait(lambda m: m.get("type") == "call.incoming" and m.get("call_id") == cid, 5)
    if not check(f"{label}: the call rings and reaches the brain",
                 status(ring) == 180 and inc is not None, ring and ring[0]):
        return None
    brain.wait(lambda m: m.get("call_id") == cid and m.get("state") == "early", 3)
    brain.send({"type": "call.answer", "call_id": cid})
    ok = src.wait_response(cid, lambda m: (status(m) or 0) >= 200, 5)
    if not check(f"{label}: the brain answers it (200)", status(ok) == 200, ok and ok[0]):
        return None
    ack(src, gw.target, ok)
    brain.wait(lambda m: m.get("call_id") == cid and m.get("state") == "confirmed", 5)
    return ok


def hang_up(brain, cid):
    brain.send({"type": "call.hangup", "call_id": cid})
    return brain.wait(lambda m: m.get("call_id") == cid and m.get("state") == "disconnected", 5)


def tx_requests(text):
    """pjsua's trace of every request the gateway sent: (method, destination ip, text)."""
    text = text.replace("\n| ", "\n")  # the mark on an entry's lines after its first
    out = []
    for m in re.finditer(r"TX \d+ bytes Request msg (\S+?)/cseq=\d+ \([^)]*\) to \w+ "
                         r"([\d.]+):\d+:\n(.*?)\n--end msg--", text, re.S):
        out.append((m.group(1), m.group(2), m.group(3)))
    return out


def gw_conf(port, mode, sock, realm="*", **kw):
    conf = base_conf(port, sip_source_filter=mode, sip_source_allow=TRUNK, uds_path=sock,
                     register="true", registrar_uri=f"sip:{REGISTRAR}:{kw.pop('reg_port')}",
                     realm=realm, username=USER, password=PASSWORD, nameserver="none",
                     reg_failover="false", aec="false", log_level=4, app_log_level=4)
    conf.update(kw)
    return conf


class World:
    """The registrar, the trunk, a direct caller, the attacker, and the trunk-address
    socket an attacker forges its answers from."""

    def __init__(self):
        self.reg = Node("reg", REGISTRAR, 0, "ok", grant=60, user=USER, password=PASSWORD)
        self.reg.port = self.reg.sock.getsockname()[1]
        self.reg.start()
        self.trunk = Peer(TRUNK)
        self.caller = Peer(CALLER)
        self.attacker = Peer(ATTACKER)
        self.forger = Peer(TRUNK)
        self.other = Peer(OTHER)
        self.regpeer = Peer(REGISTRAR)  # signalling from the registrar's (learned) address

    def close(self):
        self.reg.stop()
        for p in (self.trunk, self.caller, self.attacker, self.forger, self.other,
                  self.regpeer):
            p.close()


def start(work, name, conf_kw, check, world, env_extra=None):
    sock = os.path.join(work, name + ".sock")
    conf = gw_conf(PORTS[name], conf_kw.pop("mode", "log"), sock, reg_port=world.reg.port,
                   **conf_kw)
    gw = Gateway(work_binary, work, name, conf, env_extra)
    if not check(f"{name}: gateway up", gw.ready, gw.text()[-800:]):
        gw.stop()
        return None, None
    brain = Brain(sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    registered = gw.wait_log("[reg] REGISTERED", 5)
    check(f"{name}: control: REGISTER answers the registrar's challenge and registers",
          registered and any(e["auth"] for e in world.reg.events), gw.lines("[reg]"))
    return gw, brain


def attack_checks(label, check, world, gw, cid, peer=None):
    """The attacker got the gateway's BYE, challenged it, and never got credentials."""
    peer = peer or world.attacker
    got = peer.got(cid)
    byes = [r for r in got if r[1].startswith("BYE ")]
    check(f"{label}: the gateway's BYE reached the attacker, which challenged it",
          bool(byes), [r[1] for r in got])
    leaked = [r[1] + " | " + next((ln for ln in r[3].split("\r\n") if AUTH_RE.match(ln)), "")
              for r in got if AUTH_RE.search(r[3])]
    check(f"{label}: the attacker never receives a request with credentials", not leaked,
          [x[:160] for x in leaked])


def auth_line(gw, needle_parts):
    return [ln for ln in gw.lines("[auth]") if all(p in ln for p in needle_parts)]


def guard_checks(name, check, lines):
    errors = [ln for ln in lines if "ERROR" in ln]
    check(f"{name}: every call's dialog had its credentials cleared (no [auth] ERROR)",
          not errors, errors)
    blocked = [ln for ln in lines if "BLOCKED" in ln]
    check(f"{name}: the egress guard never had to block a request (the earlier layers "
          "refused first)", not blocked, blocked)


def common_checks(name, check, gw, brain, world, cids, refused):
    t = gw.text()
    tx = tx_requests(t)
    check(f"{name}: pjsua's trace shows the gateway's requests in its calls (the trace is on)",
          any(m in ("BYE", "INVITE", "UPDATE") for m, _, _ in tx), [m for m, _, _ in tx])
    bad = [(m, ip) for m, ip, txt in tx if AUTH_RE.search(txt)
           and not (m == "REGISTER" and ip == REGISTRAR)
           and not (m != "REGISTER" and ip in (TRUNK, REGISTRAR))]
    check(f"{name}: no request with credentials leaves the gateway but REGISTERs to the "
          "registrar and requests to the trunk's addresses", not bad, bad)
    lines = gw.lines("[auth]")
    secret = [ln for ln in lines if any(s in ln for s in (USER, PASSWORD, ATTACK_NONCE,
                                                         TRUNK_NONCE, "caller-ba34",
                                                         "contact-ba34", "svc@"))]
    check(f"{name}: no [auth] line names the username, a nonce or a user part", not secret,
          secret)
    guard_checks(name, check, lines)
    for cid in cids:
        check(f"{name}: the brain heard 'disconnected' for call {cid[:14]}",
              "disconnected" in brain.states(cid), brain.states(cid))
    for what, parts in refused:
        check(f"{name}: an [auth] line for {what}", len(auth_line(gw, parts)) >= 1,
              lines)


def finish(gw, brain, check, label):
    brain.close()
    rc, san = gw.stop()
    check(f"{label}: SIGTERM exits 0", rc == 0, f"exit {rc}")
    check(f"{label}: no sanitizer report", san == "", san)


# ---------------------------------------------------------------------------
# 1. off, log, enforce
# ---------------------------------------------------------------------------

def mode_round(work, check, mode):
    world = World()
    gw, brain = start(work, mode, {"mode": mode}, check, world)
    if not gw:
        world.close()
        return
    w = world
    cids, refused = [], []

    def call(label, src, contact, rr=None, policy=None, policy_peer=None):
        cid = f"{label.replace(' ', '-')}-{rand_token(10)}@ba34"
        (policy_peer or contact).policy[cid] = policy or {"mode": "200"}
        ok = up_call(gw, brain, src, cid, contact, rr, label=f"{mode}: {label}", check=check)
        if ok:
            check(f"{mode}: {label}: the brain's hangup ends it", hang_up(brain, cid) is not None)
            time.sleep(1.0)  # the BYE, its challenge, and what (if anything) follows
            cids.append(cid)
        return cid, ok

    if mode != "enforce":
        for code in ("401", "407"):
            label = f"direct call {code}"
            cid, ok = call(label, w.caller, w.attacker, policy={"mode": code})
            if ok:
                attack_checks(f"{mode}: {label}", check, w, gw, cid)
                refused.append((label, [f"{code} to BYE", f'realm "{ATTACK_REALM}"',
                                        f"{ATTACKER}:{w.attacker.port}", "not answered"]))
        # Its slot is the one the trunk calls below get next: they must be answered.
        label = "direct call, Record-Route at the trunk"
        cid, ok = call(label, w.caller, w.attacker, rr=w.trunk, policy_peer=w.trunk,
                       policy={"mode": "401", "realm": TRUNK_REALM, "nonce": TRUNK_NONCE})
        if ok:
            byes = [r for r in w.trunk.got(cid) if r[1].startswith("BYE ")]
            check(f"{mode}: {label}: the BYE went through the trunk, for the attacker's Contact, "
                  "without credentials",
                  len(byes) == 1 and f"{ATTACKER}:{w.attacker.port}" in byes[0][1]
                  and not AUTH_RE.search(byes[0][3]), [r[1] for r in byes])
            refused.append((label, ["401 to BYE", f"sent to {TRUNK}:{w.trunk.port}",
                                    f"not answered: the call's INVITE came from {CALLER}:"
                                    f"{w.caller.port}, which is not a trunk address"]))
    label = "forged trunk INVITE, Contact at the attacker"
    cid, ok = call(label, w.trunk, w.attacker, policy={"mode": "401"})
    if ok:
        attack_checks(f"{mode}: {label}", check, w, gw, cid)
        refused.append((label, ["401 to BYE", f"{ATTACKER}:{w.attacker.port}", "not answered"]))
    label = "forged trunk INVITE, 401 forged from the trunk address"
    cid, ok = call(label, w.trunk, w.attacker, policy={"mode": "forge401", "forger": w.forger})
    if ok:
        attack_checks(f"{mode}: {label}", check, w, gw, cid)
        refused.append((label, ["401 to BYE", f"from {TRUNK}:{w.forger.port}",
                                f"{ATTACKER}:{w.attacker.port}", "not answered"]))
    label = "trunk INVITE, Record-Route at the attacker"
    cid, ok = call(label, w.trunk, w.trunk, rr=w.attacker, policy={"mode": "401"},
                   policy_peer=w.attacker)
    if ok:
        attack_checks(f"{mode}: {label}", check, w, gw, cid)
        check(f"{mode}: {label}: the BYE did go to the Record-Route, not the Contact",
              not any(r[1].startswith("BYE ") for r in w.trunk.got(cid)))
        refused.append((label, ["401 to BYE", f"{ATTACKER}:{w.attacker.port}", "not answered"]))

    # Controls: the trunk.
    label = "trunk call, BYE answered 200"
    cid, ok = call(label, w.trunk, w.trunk, policy={"mode": "200"})
    if ok:
        got = w.trunk.got(cid)
        byes = [r for r in got if r[1].startswith("BYE ")]
        check(f"{mode}: control: {label}: one BYE, no credentials",
              len(byes) == 1 and not AUTH_RE.search(byes[0][3]), [r[1] for r in got])
    def answered_once(label, peer, cid, code, src, match):
        byes = [r for r in peer.got(cid) if r[1].startswith("BYE ")]
        authed = [r for r in byes if AUTH_RE.search(r[3])]
        hdr = authed[0][3] if authed else ""
        check(f"{mode}: control: {label}: the BYE is re-sent once, with the credentials, "
              f"to {peer.ip}",
              len(byes) == 2 and len(authed) == 1 and f'username="{USER}"' in hdr
              and f'realm="{TRUNK_REALM}"' in hdr and f'nonce="{TRUNK_NONCE}"' in hdr,
              [r[1] for r in byes])
        lines = auth_line(gw, [f"{code} to BYE from {src}", f'realm "{TRUNK_REALM}"',
                               f"sent to {peer.ip}:{peer.port}",
                               f"answered with the trunk credentials ({match})"])
        check(f"{mode}: control: {label}: an [auth] line says it was answered", len(lines) == 1,
              gw.lines("[auth]"))
        return lines

    # An SBC that hands over the far end's Contact, itself in the Record-Route. (`forger` is
    # only another port of the trunk's here, for [auth] lines of its own.)
    label = "trunk call, an inner Contact, BYE challenged 401"
    cid, ok = call(label, w.forger, w.other, rr=w.forger, policy_peer=w.forger,
                   policy={"mode": "401", "realm": TRUNK_REALM, "nonce": TRUNK_NONCE})
    if ok:
        answered_once(label, w.forger, cid, "401", f"{TRUNK}:{w.forger.port}",
                      f"sip_source_allow {TRUNK}")
    # An SBC that answers from another address than the one we sent to: the request went
    # to the trunk, so it is answered, and the line says where the challenge came from.
    label = "trunk call, BYE challenged 401 from another provider address"
    cid, ok = call(label, w.trunk, w.trunk, policy={"mode": "forge401", "forger": w.other,
                                                    "realm": TRUNK_REALM, "nonce": TRUNK_NONCE})
    if ok:
        lines = answered_once(label, w.trunk, cid, "401", f"{OTHER}:{w.other.port}",
                              f"sip_source_allow {TRUNK}")
        check(f"{mode}: control: {label}: the line says the challenge's source is not a trunk "
              "address", lines and "came from an address that is not a trunk address" in lines[0],
              lines)
    # A call from the registrar's own address (learned from the REGISTER, not configured).
    label = "registrar-address call, BYE challenged 401"
    cid, ok = call(label, w.regpeer, w.regpeer,
                   policy={"mode": "401", "realm": TRUNK_REALM, "nonce": TRUNK_NONCE})
    if ok:
        lines = answered_once(label, w.regpeer, cid, "401", f"{REGISTRAR}:{w.regpeer.port}",
                              f"registrar: {REGISTRAR}")
        check(f"{mode}: control: {label}: no note about the source (it is a trunk address)",
              lines and "not a trunk address" not in lines[0], lines)
    for code in ("401", "407"):
        label = f"trunk call, BYE challenged {code} by the trunk"
        cid, ok = call(label, w.trunk, w.trunk,
                       policy={"mode": code, "realm": TRUNK_REALM, "nonce": TRUNK_NONCE})
        if ok:
            answered_once(label, w.trunk, cid, code, f"{TRUNK}:{w.trunk.port}",
                          f"sip_source_allow {TRUNK}")
    common_checks(mode, check, gw, brain, w, cids, refused)
    finish(gw, brain, check, mode)
    world.close()


# ---------------------------------------------------------------------------
# 2. realm
# ---------------------------------------------------------------------------

def realm_round(work, check):
    name = "realm"
    world = World()
    gw, brain = start(work, name, {"mode": "log", "realm": TRUNK_REALM}, check, world)
    if not gw:
        world.close()
        return
    w = world
    cids = []
    for realm, answered in (("elsewhere.test", False), (TRUNK_REALM, True)):
        label = f"trunk BYE challenged with realm {realm}"
        cid = f"realm-{rand_token(10)}@ba34"
        w.trunk.policy[cid] = {"mode": "401", "realm": realm, "nonce": TRUNK_NONCE}
        ok = up_call(gw, brain, w.trunk, cid, w.trunk, label=f"{name}: {label}", check=check)
        if not ok:
            continue
        hang_up(brain, cid)
        time.sleep(1.0)
        cids.append(cid)
        byes = [r for r in w.trunk.got(cid) if r[1].startswith("BYE ")]
        authed = [r for r in byes if AUTH_RE.search(r[3])]
        if answered:
            check(f"{name}: {label}: answered (the conf's realm)", len(authed) == 1,
                  [r[1] for r in byes])
        else:
            check(f"{name}: {label}: not answered (not the conf's realm)",
                  len(byes) == 1 and not authed, [r[1] for r in byes])
            check(f"{name}: {label}: an [auth] line names the realm",
                  len(auth_line(gw, ["401 to BYE", 'realm "elsewhere.test"', "not answered"]))
                  == 1, gw.lines("[auth]"))
    # Six digest challenges in one 401 (the challenger chooses how many): the line names
    # four realms and counts the rest.
    label = "trunk BYE challenged with six digest headers"
    cid = f"realm6-{rand_token(10)}@ba34"
    w.trunk.policy[cid] = {"mode": "401", "realm": TRUNK_REALM, "nonce": TRUNK_NONCE,
                           "copies": 6}
    ok = up_call(gw, brain, w.trunk, cid, w.trunk, label=f"{name}: {label}", check=check)
    if ok:
        hang_up(brain, cid)
        time.sleep(1.0)
        cids.append(cid)
        lines = auth_line(gw, ["401 to BYE", ", ".join([f'"{TRUNK_REALM}"'] * 4) + " +2 more"])
        check(f"{name}: {label}: the [auth] line names four realms and counts the other two",
              len(lines) == 1, gw.lines("[auth]"))
    common_checks(name, check, gw, brain, w, cids, [])
    finish(gw, brain, check, name)
    world.close()


# ---------------------------------------------------------------------------
# 3. shutdown
# ---------------------------------------------------------------------------

def shutdown_case(work, check, name, peer_of, policy, env_extra=None):
    """A call up at SIGTERM; its far end (`peer_of(world)`, also its Contact) answers the
    gateway's BYE per `policy`. Returns (world, gw, cid, peer) after the gateway exited, or
    None."""
    world = World()
    gw, brain = start(work, name, {"mode": "log"}, check, world, env_extra)
    if not gw:
        world.close()
        return None
    peer = peer_of(world)
    src = world.trunk if peer is world.trunk else world.caller
    cid = f"{name}-{rand_token(10)}@ba34"
    peer.policy[cid] = policy
    ok = up_call(gw, brain, src, cid, peer, label=name, check=check)
    if not ok:
        finish(gw, brain, check, name)
        world.close()
        return None
    time.sleep(0.3)
    brain.close()
    rc, san = gw.stop()
    check(f"{name}: SIGTERM exits 0", rc == 0, f"exit {rc}")
    check(f"{name}: no sanitizer report", san == "", san)
    t = gw.text()
    check(f"{name}: the gateway received the late 401 (the round is not vacuous)",
          re.search(r"RX \d+ bytes Response msg 401/BYE/cseq=\d+", t) is not None)
    tx = tx_requests(t)
    bad = [(m, ip) for m, ip, txt in tx if AUTH_RE.search(txt)
           and not (m == "REGISTER" and ip == REGISTRAR) and not (m != "REGISTER" and ip == TRUNK)]
    check(f"{name}: no request with credentials but REGISTERs and requests to the trunk",
          not bad, bad)
    guard_checks(name, check, gw.lines("[auth]"))
    check(f"{name}: control: the un-REGISTER at shutdown still answers the registrar's "
          "challenge", any(e["auth"] and e["expires"] == "0" for e in world.reg.events),
          [(e["action"], e["auth"], e["expires"]) for e in world.reg.events])
    return world, gw, cid, peer


def shutdown_round(work, check):
    # 1. The trunk challenges the BYE of a call hung up at shutdown, a second later: the
    #    gateway waits for the BYE before it removes the account, so the challenge is
    #    answered, to the trunk, and the trunk's leg ends.
    name = "shutdown"
    r = shutdown_case(work, check, name, lambda w: w.trunk,
                      {"mode": "delay401", "delay": 1.0, "realm": TRUNK_REALM,
                       "nonce": TRUNK_NONCE})
    if r:
        world, gw, cid, peer = r
        byes = [x for x in peer.got(cid) if x[1].startswith("BYE ")]
        authed = [x for x in byes if AUTH_RE.search(x[3])]
        check(f"{name}: the trunk's late 401 is answered once, with the credentials, to the trunk",
              len(authed) == 1 and f'nonce="{TRUNK_NONCE}"' in authed[0][3],
              [x[1] for x in byes])
        check(f"{name}: an [auth] line says it was answered",
              len(auth_line(gw, ["401 to BYE", f'realm "{TRUNK_REALM}"',
                                 "answered with the trunk credentials"])) == 1, gw.lines("[auth]"))
        t = gw.text()
        check(f"{name}: the gateway waited for the BYE before removing the account",
              "[gw] the BYEs of 1 calls hung up at shutdown were answered" in t
              and 0 <= t.rfind("Response msg 200/BYE") < t.find("Deleting account"),
              [ln for ln in t.splitlines() if ln.startswith("[gw] the BYEs") or "still unanswered" in ln])
        world.close()
    # 2. The attacker challenges it a second later: still within the wait, so the decision
    #    refuses it, with its line.
    name = "shutdown-attacker"
    r = shutdown_case(work, check, name, lambda w: w.attacker,
                      {"mode": "delay401", "delay": 1.0})
    if r:
        world, gw, cid, peer = r
        attack_checks(name, check, world, gw, cid)
        check(f"{name}: an [auth] line for the refusal",
              len(auth_line(gw, ["401 to BYE", f"{ATTACKER}:{peer.port}", "not answered"])) == 1,
              gw.lines("[auth]"))
        world.close()
    # 3. The same, with the wait cut short (TEAPORT_SIP_TEST_BYE_WAIT_MS), so the 401 lands
    #    after the account is gone: pjsua then answers from the call's dialog itself, which
    #    has no credentials (layer 1).
    name = "shutdown-late"
    r = shutdown_case(work, check, name, lambda w: w.attacker,
                      {"mode": "delay401", "delay": 1.0},
                      env_extra={"TEAPORT_SIP_TEST_BYE_WAIT_MS": "1"})
    if r:
        world, gw, cid, peer = r
        attack_checks(name, check, world, gw, cid)
        t = gw.text()
        m = re.search(r"RX \d+ bytes Response msg 401/BYE", t)
        check(f"{name}: the 401 arrived after the account was removed",
              m is not None and 0 <= t.find("Deleting account") < m.start())
        world.close()


# ---------------------------------------------------------------------------
# 4. timer
# ---------------------------------------------------------------------------

def timer_round(work, check):
    name = "timer"
    world = World()
    gw, brain = start(work, name, {"mode": "log"}, check, world)
    if not gw:
        world.close()
        return
    w = world
    cid = f"timer-{rand_token(10)}@ba34"
    w.attacker.policy[cid] = {"mode": "401"}
    ok = up_call(gw, brain, w.caller, cid, w.attacker,
                 extra="Supported: timer\r\nSession-Expires: 90;refresher=uas\r\nMin-SE: 90\r\n",
                 label=name, check=check)
    if ok:
        check(f"{name}: the gateway is the refresher (its 200 says refresher=uas)",
              "refresher=uas" in h(ok[1], "session-expires"), h(ok[1], "session-expires"))
        refresh = w.attacker.wait_request(
            cid, lambda r: r[1].startswith(("UPDATE ", "INVITE ")), 55)
        check(f"{name}: the gateway's session refresh reached the attacker's Contact",
              refresh is not None)
        time.sleep(1.5)
        got = w.attacker.got(cid)
        leaked = [r[1] for r in got if AUTH_RE.search(r[3])]
        check(f"{name}: the refresh's challenge is never answered with credentials",
              not leaked, leaked)
        if refresh:
            meth = refresh[1].split()[0]
            check(f"{name}: an [auth] line for the refused refresh",
                  len(auth_line(gw, [f"401 to {meth}", f"{ATTACKER}:{w.attacker.port}",
                                     "not answered"])) >= 1, gw.lines("[auth]"))
        check(f"{name}: the call is still up", "disconnected" not in brain.states(cid),
              brain.states(cid))
        bye_from(w.caller, gw.target, ok)
        r = w.caller.wait_response(cid, lambda m: "BYE" in h(m[1], "cseq"), 5)
        check(f"{name}: the caller's BYE ends it (200)", status(r) == 200, r and r[0])
        brain.wait(lambda m: m.get("call_id") == cid and m.get("state") == "disconnected", 5)
        common_checks(name, check, gw, brain, w, [cid], [])
    finish(gw, brain, check, name)
    world.close()


work_binary = None


def main():
    global work_binary
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-b", "--binary", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "build", "teaport-sip"))
    ap.add_argument("-k", help="only these rounds (comma-separated: off,log,enforce,realm,"
                               "shutdown,timer)")
    ap.add_argument("--keep", action="store_true", help="keep the logs even when it passes")
    args = ap.parse_args()
    work_binary = os.path.abspath(args.binary)
    if not os.access(work_binary, os.X_OK):
        print(f"no gateway binary at {work_binary}", file=sys.stderr)
        return 2
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).bind((ATTACKER, 0))
    except OSError as e:
        print(f"cannot bind {ATTACKER} ({e}): this test needs all of 127/8 on loopback "
              "(Linux)", file=sys.stderr)
        return 2
    work = tempfile.mkdtemp(prefix="tsip-byeauth-")
    check = Checks()
    rounds = {"off": lambda w, c: mode_round(w, c, "off"),
              "log": lambda w, c: mode_round(w, c, "log"),
              "enforce": lambda w, c: mode_round(w, c, "enforce"),
              "realm": realm_round, "shutdown": shutdown_round, "timer": timer_round}
    only = args.k.split(",") if args.k else list(rounds)
    for name in only:
        print(f"--- {name}", flush=True)
        rounds[name](work, check)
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
