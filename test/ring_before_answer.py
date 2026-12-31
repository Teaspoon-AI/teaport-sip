#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Brain-driven answering (auto_answer=false) and one call at a time, on the wire.

A gateway on a throwaway port (register=false, its own socket), this script as both the
caller (a minimal SIP UAC over UDP) and the brain (the UDS protocol):

  1. Ringing: the INVITE gets 100, then 180 Ringing with a To-tag and no SDP, and no
     200 until the brain sends call.answer. The brain sees incoming, then early.
  2. A call.answer naming another call is ignored (logged, no 200); the right one
     answers: 200, ACK, and the brain sees connecting and confirmed.
  3. While that call is up, a second INVITE is turned away with 486 Busy Here, the
     brain hears nothing of it, and the first call is untouched: a call.hangup naming
     another call is ignored, the right one sends the caller a BYE and the brain a
     disconnected for the first call.
  4. A caller who gives up while it rings (CANCEL): 200 for the CANCEL, 487 for the
     INVITE, and the brain gets disconnected, never confirmed.
  5. A second INVITE while the first only RINGS is turned away too (486), and the first
     still answers. (Every 486 carries a To-tag; the in-dialog re-INVITE and UPDATE of
     the call that is up are not "a second call" and get 200.)

  python3 test/ring_before_answer.py [-b build/teaport-sip] [-p PORT]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import json
import os
import random
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

MSG_CONTROL = 0x01


def rand_token(n=10):
    return "%0*x" % (n, random.getrandbits(4 * n))


def parse(data):
    text = data.decode("utf-8", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    hdrs = {}
    compact = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
               "c": "content-type", "l": "content-length"}
    for ln in lines[1:]:
        k, sep, v = ln.partition(":")
        if sep:
            k = k.strip().lower()
            hdrs.setdefault(compact.get(k, k), []).append(v.strip())
    return lines[0], hdrs, body


def h(hdrs, name):
    v = hdrs.get(name)
    return v[0] if v else ""


def wait_ready(proc, logpath, timeout=15):
    """Wait for the gateway's "ready" line. Its socket file appears a little earlier, when a
    call can still be refused."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and proc.poll() is None:
        with open(logpath, errors="replace") as f:
            if "[gw] ready" in f.read():
                return True
        time.sleep(0.02)
    return False


class Uac:
    """One caller: an INVITE dialog, driven by hand."""

    def __init__(self, target):
        self.target = target
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.call_id = f"{rand_token(16)}@ring-test"
        self.ftag = rand_token(8)
        self.branch = rand_token()
        self.ruri = f"sip:svc@{target[0]}:{target[1]}"
        self.to = None  # the To header with the gateway's tag, once one comes

    def send(self, text):
        self.sock.sendto(text.encode(), self.target)

    def head(self, method, cseq, branch=None, to=None, ruri=None):
        return (f"{method} {ruri or self.ruri} SIP/2.0\r\n"
                f"Via: SIP/2.0/UDP 127.0.0.1:{self.port};branch=z9hG4bK{branch or self.branch};rport\r\n"
                f"From: <sip:caller@127.0.0.1:{self.port}>;tag={self.ftag}\r\n"
                f"To: {to or '<' + self.ruri + '>'}\r\n"
                f"Call-ID: {self.call_id}\r\nCSeq: {cseq} {method}\r\nMax-Forwards: 70\r\n"
                f"Contact: <sip:caller@127.0.0.1:{self.port}>\r\n")

    def sdp(self, version=1):
        return ("v=0\r\n"
                f"o=- 4242 {version} IN IP4 127.0.0.1\r\n"
                "s=ring\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                f"m=audio {40000 + self.port % 20000} RTP/AVP 0\r\n"
                "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")

    def invite(self):
        sdp = self.sdp()
        self.send(self.head("INVITE", 1) + "Content-Type: application/sdp\r\n"
                  f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")

    def in_dialog(self, method, cseq, ok, body=None):
        """A request inside the dialog the 200 `ok` set up (to its Contact, with its
        To-tag): a re-INVITE or an UPDATE of the call that is up."""
        m = re.search(r"<([^>]+)>", h(ok[1], "contact"))
        branch = rand_token()
        text = self.head(method, cseq, branch=branch, to=h(ok[1], "to"),
                         ruri=m.group(1) if m else self.ruri)
        if body:
            text += f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}"
        else:
            text += "Content-Length: 0\r\n\r\n"
        self.send(text)
        return branch

    def cancel(self):
        self.send(self.head("CANCEL", 1) + "Content-Length: 0\r\n\r\n")

    def ack(self, to, ok=None, cseq=1):
        """ACK a final response. A 2xx ACK is a new transaction (new branch, to the
        Contact); a non-2xx one (486, 487, 480) belongs to the INVITE's own, so it reuses
        the INVITE's branch and Request-URI."""
        if ok is None:
            self.send(self.head("ACK", cseq, branch=self.branch, to=to)
                      + "Content-Length: 0\r\n\r\n")
            return
        m = re.search(r"<([^>]+)>", h(ok[1], "contact"))
        self.send(self.head("ACK", cseq, branch=rand_token(), to=to,
                            ruri=m.group(1) if m else self.ruri) + "Content-Length: 0\r\n\r\n")

    def recv(self, timeout):
        """The next message for this dialog (a request from the gateway is answered
        200 and returned too), or None."""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([self.sock], [], [], left)
            if not r:
                return None
            start, hdrs, body = parse(self.sock.recvfrom(65535)[0])
            if h(hdrs, "call-id") != self.call_id:
                continue
            if not start.startswith("SIP/2.0"):
                lines = ["SIP/2.0 200 OK"] + [f"Via: {v}" for v in hdrs.get("via", [])]
                lines += [f"From: {h(hdrs, 'from')}", f"To: {h(hdrs, 'to')}",
                          f"Call-ID: {self.call_id}", f"CSeq: {h(hdrs, 'cseq')}",
                          "Content-Length: 0", "", ""]
                self.send("\r\n".join(lines))
            return start, hdrs, body

    def until(self, pred, timeout, seen):
        """Collect messages into `seen` until one satisfies pred (returned) or timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            m = self.recv(deadline - time.monotonic())
            if m is None:
                break
            seen.append(m)
            if pred(m):
                return m
        return None


class Brain:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.connect(path)
        self.msgs = []

    def send(self, obj):
        self.s.send(bytes([MSG_CONTROL]) + json.dumps(obj).encode())

    def until(self, pred, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r, _, _ = select.select([self.s], [], [], max(0.0, deadline - time.monotonic()))
            if not r:
                break
            d = self.s.recv(4096)
            if not d:
                break
            if d[0] == MSG_CONTROL:
                m = json.loads(d[1:])
                self.msgs.append(m)
                if pred(m):
                    return m
        return None

    def states(self, call_id):
        return [m["state"] for m in self.msgs
                if m.get("type") == "call.state" and m.get("call_id") == call_id]


def status(m):
    return int(m[0].split()[1]) if m and m[0].startswith("SIP/2.0") else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5094)
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="ring-")

    def start(port, name, extra=""):
        """A gateway on `port` with its own conf, socket and log (`name`)."""
        sock = os.path.join(work, f"{name}.sock")
        conf = os.path.join(work, f"{name}.conf")
        with open(conf, "w") as f:
            f.write(f"bind_addr = 127.0.0.1\nsip_port = {port}\n"
                    f"id_uri = sip:svc@127.0.0.1:{port}\nregister = false\n"
                    f"uds_path = {sock}\nauto_answer = false\naec = false\n"
                    f"log_level = 3\napp_log_level = 3\n{extra}")
        log = open(os.path.join(work, f"{name}.log"), "w")
        proc = subprocess.Popen([args.binary, conf], stdout=log, stderr=subprocess.STDOUT)
        wait_ready(proc, log.name)
        return proc, log, sock

    def stop(proc, log):
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()

    gw, log, sock = start(args.port, "gateway")
    fails = []

    def check(name, ok, detail=""):
        print(("PASS  " if ok else "FAIL  ") + name + (f"  ({detail})" if detail and not ok else ""))
        if not ok:
            fails.append(name)

    try:
        brain = Brain(sock)
        brain.until(lambda m: m.get("type") == "hello", 5)
        target = ("127.0.0.1", args.port)

        # 1. It rings, and waits for the brain.
        a = Uac(target)
        a.invite()
        seen = []
        ring = a.until(lambda m: status(m) == 180, 5, seen)
        check("1: 180 Ringing at once", ring is not None, [s[0] for s in seen])
        check("1: the 180 carries a To-tag", ring is not None and "tag=" in h(ring[1], "to"))
        check("1: the 180 carries no SDP", ring is not None and not ring[2].strip())
        early = a.until(lambda m: (status(m) or 0) >= 200, 1.0, seen)
        check("1: no final response before call.answer", early is None, early and early[0])
        brain.until(lambda m: m.get("state") == "early", 3)
        check("1: the brain sees incoming, then early", brain.states(a.call_id)[:2] == ["incoming", "early"],
              brain.states(a.call_id))

        # 2. A late answer for another call is not this call's.
        brain.send({"type": "call.answer", "call_id": "some-other-call"})
        stray = a.until(lambda m: (status(m) or 0) >= 200, 1.0, seen)
        check("2: a call.answer naming another call is ignored", stray is None, stray and stray[0])
        brain.send({"type": "call.answer", "call_id": a.call_id})
        ok = a.until(lambda m: status(m) == 200, 5, seen)
        check("2: the right call.answer answers it (200)", ok is not None)
        if ok:
            a.ack(h(ok[1], "to"), ok)
        brain.until(lambda m: m.get("state") == "confirmed", 5)
        check("2: the brain sees connecting and confirmed",
              brain.states(a.call_id)[-2:] == ["connecting", "confirmed"], brain.states(a.call_id))

        # 3. A second call while it is up: busy, and the first is untouched.
        b = Uac(target)
        b.invite()
        busy = b.until(lambda m: (status(m) or 0) >= 200, 5, [])
        check("3: a second INVITE during a call gets 486 Busy Here", status(busy) == 486,
              busy and busy[0])
        check("3: ...with a To-tag", busy is not None and "tag=" in h(busy[1], "to"))
        if busy:
            b.ack(h(busy[1], "to"))
        # The call that is up re-INVITEs (a hold, a codec change) and UPDATEs: its own
        # dialog, not a second call.
        if ok:
            a.in_dialog("INVITE", 2, ok, a.sdp(2))
            re_ok = a.until(lambda m: "INVITE" in h(m[1], "cseq") and h(m[1], "cseq").startswith("2")
                            and (status(m) or 0) >= 200, 5, [])
            check("3: the live call's re-INVITE gets 200, not 486", status(re_ok) == 200,
                  re_ok and re_ok[0])
            if re_ok:
                a.ack(h(re_ok[1], "to"), re_ok, cseq=2)
            a.in_dialog("UPDATE", 3, ok)
            up = a.until(lambda m: "UPDATE" in h(m[1], "cseq") and (status(m) or 0) >= 200, 5, [])
            check("3: the live call's UPDATE is not refused busy", status(up) not in (None, 486),
                  up and up[0])
        heard = brain.until(lambda m: m.get("call_id") == b.call_id, 1.0)
        check("3: the brain hears nothing of the second call", heard is None, heard)
        brain.send({"type": "call.hangup", "call_id": b.call_id})
        bye = a.until(lambda m: m[0].startswith("BYE"), 1.0, [])
        check("3: a call.hangup naming another call is ignored", bye is None)
        brain.send({"type": "call.hangup", "call_id": a.call_id})
        bye = a.until(lambda m: m[0].startswith("BYE"), 5, [])
        check("3: the right call.hangup ends the first call (BYE)", bye is not None)
        brain.until(lambda m: m.get("state") == "disconnected", 5)
        check("3: ...and the brain gets its disconnected",
              brain.states(a.call_id)[-1:] == ["disconnected"], brain.states(a.call_id))

        # 4. The caller gives up while it rings.
        time.sleep(0.5)
        c = Uac(target)
        c.invite()
        seen = []
        c.until(lambda m: status(m) == 180, 5, seen)
        c.cancel()
        fin = c.until(lambda m: "INVITE" in h(m[1], "cseq") and (status(m) or 0) >= 200, 5, seen)
        check("4: a CANCEL while ringing: 487 for the INVITE", status(fin) == 487, fin and fin[0])
        check("4: ...and 200 for the CANCEL",
              any(status(m) == 200 and "CANCEL" in h(m[1], "cseq") for m in seen))
        if fin:
            c.ack(h(fin[1], "to"))  # the INVITE's branch: a non-2xx ACK
        brain.until(lambda m: m.get("call_id") == c.call_id and m.get("state") == "disconnected", 5)
        check("4: the brain gets disconnected, never confirmed",
              brain.states(c.call_id)[-1:] == ["disconnected"]
              and "confirmed" not in brain.states(c.call_id), brain.states(c.call_id))

        # 5. A second call while the first only rings.
        time.sleep(0.5)
        d, e = Uac(target), Uac(target)
        d.invite()
        d.until(lambda m: status(m) == 180, 5, [])
        e.invite()
        busy = e.until(lambda m: (status(m) or 0) >= 200, 5, [])
        check("5: a second INVITE while one rings gets 486", status(busy) == 486, busy and busy[0])
        check("5: ...with a To-tag", busy is not None and "tag=" in h(busy[1], "to"))
        if busy:
            e.ack(h(busy[1], "to"))
        brain.send({"type": "call.answer", "call_id": d.call_id})
        ok = d.until(lambda m: status(m) == 200, 5, [])
        check("5: the ringing call still answers", ok is not None)
        if ok:
            d.ack(h(ok[1], "to"), ok)
            brain.send({"type": "call.hangup", "call_id": d.call_id})
            d.until(lambda m: m[0].startswith("BYE"), 5, [])
    finally:
        stop(gw, log)
    with open(os.path.join(work, "gateway.log"), errors="replace") as fh:
        text = fh.read()
    check("the ignored messages are logged", text.count("which is not the active call") == 2)
    check("the gateway exited cleanly", gw.returncode == 0, gw.returncode)

    if fails:
        print(text[-4000:])
        print(f"RESULT: FAIL ({len(fails)})  logs in {work}")
        sys.exit(1)
    shutil.rmtree(work, ignore_errors=True)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
