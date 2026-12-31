#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Random input against a live gateway: it must not crash, and must still take a call.

One caller sends random SDP (in INVITEs, re-INVITEs, UPDATEs, ACKs) and random requests in
a call; meanwhile random RTP and RTCP go to the call's media ports, and SIP messages with
random damage to the SIP port. A sanitizer build finds the most.

    fuzz.py [-b BINARY] [-s SEED] [-t SECONDS] [-p PORT]

The seed fixes what is sent, not its timing. Exit 0 if the gateway survived.
"""
import argparse
import os
import random
import re
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Checks, Gateway  # noqa: E402
from media_changes import AUDIO, Caller, sdp  # noqa: E402
from ring_before_answer import h, status  # noqa: E402

PROTOS = ["RTP/AVP"] * 8 + ["RTP/AVPF", "RTP/SAVP", "UDP/TLS/RTP/SAVPF", "TCP", "udptl",
                            "RTP/AVP/X", "rtp/avp"]
FORMATS = ["0"] * 6 + ["8", "0 8 101", "96", "111", "98", "", "999", "-1", "0 0 0", "96 97", "*"]
ATTRS = ["a=sendrecv", "a=inactive", "a=sendonly", "a=recvonly", "a=rtpmap:96 opus/48000/2",
         "a=rtpmap:96 opus/48000/255", "a=rtpmap:0 PCMU/8000", "a=rtpmap:101 telephone-event/8000",
         "a=fmtp:101 0-15", "a=rtpmap:96 PCMU/0", "a=rtpmap:96 L16/44100/2", "a=rtpmap:98 t140/1000",
         "a=rtpmap:98 red/1000", "a=fmtp:98 98/98/98/98/98/98/98", "a=fmtp:96 " + "x=1;" * 60,
         "a=ptime:0", "a=ptime:-5", "a=ptime:100000", "a=maxptime:0", "a=rtcp:0", "a=rtcp:99999",
         "a=rtcp-mux", "a=mid:0", "a=ssrc:1 cname:x", "a=rtcp-fb:* nack", "a=setup:actpass",
         "a=candidate:1 1 UDP 1 192.0.2.1 1 typ host", "a=ice-ufrag:x", "c=IN IP4 0.0.0.0",
         "c=IN IP6 ::1", "b=AS:0", "b=TIAS:99999999999", "a=rtpmap:", "a=rtpmap:96", "a="]
HEADERS = ["Via: SIP/2.0/UDP ;branch=", "Via: SIP/2.0/UDP [::1]:99999;rport;received=x",
           "Contact: *", "Contact: <sip:", 'Contact: "x\\" <sip:a@b>;expires=-1', "Route: <sip:;lr>",
           "Record-Route: <sip:x@[::]>,,", "Require: 100rel, timer, x", "Supported: timer",
           "Session-Expires: 0;refresher=x", "Session-Expires: 4294967296", "Min-SE: -1",
           "Content-Type: multipart/mixed;boundary=", "Content-Type: multipart/mixed;boundary=x",
           "Content-Length: -1", "Content-Length: 99999999", "Max-Forwards: 0", "Expires: x",
           "Authorization: Digest realm=", 'Proxy-Authorization: Digest realm="\\', "Replaces: x;",
           "RAck: 1 1 INVITE", "RSeq: 99999999999", "Event: ;", "Accept: ,", "CSeq: 99999999999 X",
           "To: <sip:x@y>;tag=", "Subject: " + "A" * 3000, "X-" + "Y" * 300 + ": z", ": x", " folded"]


def damage(rnd, data):
    """`data` with a few bytes changed, removed, repeated or cut off."""
    data = bytearray(data)
    for _ in range(rnd.randrange(1, 5)):
        i = rnd.randrange(len(data) + 1)
        n = rnd.choice([0, 1, 1, 2, 8, 40])
        what = rnd.choice([b"", b"\0", b"\r\n", b"\xff", b'"', b"<", b";", b"%", b"[",
                           bytes(rnd.randrange(256) for _ in range(4)), bytes(data[i:i + n]) * 3])
        data[i:i + n] = what
    if rnd.random() < 0.1:
        del data[rnd.randrange(len(data) + 1):]
    return bytes(data)


def random_sdp(rnd, version):
    out = f"v=0\r\no=- 1 {version} IN IP4 127.0.0.1\r\ns=-\r\n"
    conn = rnd.random() < 0.7  # else in the media lines that need it, mostly
    out += "c=IN IP4 127.0.0.1\r\n" if conn else ""
    out += "t=0 0\r\n"
    for i in range(rnd.choice([0, 1, 1, 1, 1, 2, 2, 3, 5, 17])):
        kind = rnd.choice(["audio"] * 7 + ["AUDIO", "text", "video", "application", "image"])
        port = rnd.choice([40000 + 2 * i] * 8 + [0, 0, 0, 1, 65535, 65536, -1])
        out += f"m={kind} {port} {rnd.choice(PROTOS)} {rnd.choice(FORMATS)}\r\n"
        out += "c=IN IP4 127.0.0.1\r\n" if not conn and port and rnd.random() < 0.95 else ""
        out += "".join(rnd.choice(ATTRS) + "\r\n" for _ in range(rnd.randrange(4)))
    if rnd.random() < 0.1:
        out = damage(rnd, out.encode()).decode("latin-1").encode("ascii", "replace").decode()
    return out


class Fuzz:
    def __init__(self, gw, seed, seconds):
        self.gw, self.seed = gw, seed
        self.end = time.monotonic() + seconds
        self.media = None  # the call's RTP port
        self.sent = {"calls": 0, "answered": 0, "in-dialog": 0, "sip": 0, "media": 0}

    def going(self):
        return time.monotonic() < self.end and self.gw.alive()

    def calls(self):
        rnd = random.Random(f"{self.seed} calls")
        while self.going():
            c = Caller(self.gw.target)
            c.call(rnd.choice([random_sdp(rnd, 1), random_sdp(rnd, 1), sdp([AUDIO]), ""]))
            self.sent["calls"] += 1
            if c.ok:
                self.sent["answered"] += 1
                m = re.search(r"m=audio (\d+)", str(c.ok[2]))
                self.media = int(m.group(1)) if m else None
                for i in range(rnd.randrange(16)):
                    self.in_dialog(rnd, c, i + 2)
                    time.sleep(rnd.choice([0, 0.05, 0.1]))
                self.media = None
                if self.gw.alive():
                    c.cseq += 60
                    c.hang_up()
            c.sock.close()
            time.sleep(0.1)

    def in_dialog(self, rnd, c, version):
        self.sent["in-dialog"] += 1
        what = rnd.choice(["INVITE"] * 4 + ["no offer"] * 2 + ["UPDATE"] * 2 +
                          ["ACK", "INFO", "OPTIONS", "PRACK", "REFER", "FOO"])
        if what == "INVITE":
            c.reinvite(random_sdp(rnd, version))
        elif what == "no offer":
            c.reinvite(None, random_sdp(rnd, version))
        elif what == "ACK":
            c.in_dialog("ACK", rnd.choice([1, c.cseq, c.cseq + 50]), c.ok, random_sdp(rnd, version))
        else:
            c.cseq += 1
            c.in_dialog(what, c.cseq, c.ok, rnd.choice([None, random_sdp(rnd, version)]))
            c.until(lambda m: h(m[1], "cseq").startswith(f"{c.cseq} "), 1, [])

    def sip(self):
        """Damaged messages, from a socket of their own."""
        rnd = random.Random(f"{self.seed} sip")
        c = Caller(self.gw.target)
        while self.going():
            c.branch, c.call_id = f"z{rnd.getrandbits(60)}", f"{rnd.getrandbits(60)}@fuzz"
            body = random_sdp(rnd, 1)
            method = rnd.choice(["INVITE", "OPTIONS", "BYE", "CANCEL", "ACK", "REGISTER", "X"])
            head = c.head(method, rnd.choice([1, 1, 2**31, 2**32]))
            if rnd.random() < 0.2:
                head = head.replace(f"{method} {c.ruri} SIP/2.0", rnd.choice(
                    ["SIP/2.0 200 OK", "SIP/2.0 401 x", "SIP/2.0 99999 x", "SIP/2.0 -1"]), 1)
            head += "".join(rnd.choice(HEADERS) + "\r\n" for _ in range(rnd.randrange(4)))
            msg = (f"{head}Content-Type: application/sdp\r\n"
                   f"Content-Length: {len(body)}\r\n\r\n{body}").encode()
            c.sock.sendto(damage(rnd, msg) if rnd.random() < 0.7 else msg, self.gw.target)
            self.sent["sip"] += 1
            r = c.recv(0.004)
            while r and method == "INVITE" and (status(r) or 0) < 200:
                r = c.recv(0.02)
            if r and status(r) == 200 and "INVITE" in h(r[1], "cseq"):
                cseq = int(h(r[1], "cseq").split()[0])
                c.ack(h(r[1], "to"), r, cseq)
                c.in_dialog("BYE", cseq + 1, r)
        c.sock.close()

    def rtp(self):
        rnd = random.Random(f"{self.seed} rtp")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        seq = 0
        while self.going():
            port = self.media
            if not port:
                time.sleep(0.01)
                continue
            seq += rnd.choice([1, 1, 1, 1, 0, -3, 50, 30000])
            size = rnd.choice([160, 160, 160, 0, 1, 4, 12, 80, 1400, 8000])
            pt = rnd.choice([0, 0, 0, 0, 8, 13, 96, 98, 101, 127])
            pkt = struct.pack("!BBHII", rnd.choice([0x80] * 5 + [0x90, 0xA0, 0x8F, 0xBF, 0x40]),
                              pt | rnd.choice([0, 0, 0x80]), seq & 0xFFFF, (seq * 160) & 0xFFFFFFFF,
                              rnd.choice([1, 1, 1, 2])) + rnd.randbytes(size)
            if rnd.random() < 0.3:  # RTCP: SR, RR, SDES, BYE, APP, feedback, XR
                port += rnd.choice([0, 1, 1, 1])
                pkt = b"".join(struct.pack("!BBH", 0x80 | rnd.choice([0, 1, 1, 2, 15, 31]),
                                           rnd.randrange(200, 208), rnd.choice([0, 1, 6, 7, 12, 65535]))
                               + rnd.randbytes(rnd.choice([0, 4, 24, 28, 48]))
                               for _ in range(rnd.randrange(1, 4)))
            if rnd.random() < 0.1:
                pkt = damage(rnd, pkt)
            sock.sendto(pkt[:9000], ("127.0.0.1", port))
            self.sent["media"] += 1
            time.sleep(0.002)
        sock.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-s", "--seed", type=int, default=1)
    ap.add_argument("-t", "--seconds", type=float, default=40)
    ap.add_argument("-p", "--port", type=int, default=5130)
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="fuzz-")
    check = Checks()
    gw = Gateway(args.binary, work, "gw", args.port, {}, conf_extra="auto_answer = true\n")
    fuzz = Fuzz(gw, args.seed, args.seconds)
    threads = [threading.Thread(target=t) for t in (fuzz.calls, fuzz.sip, fuzz.rtp)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"seed {args.seed}: {fuzz.sent}")
    check("calls were answered and media was sent", fuzz.sent["answered"] and fuzz.sent["media"])
    if check("the gateway is still up", gw.alive()):
        # A damaged INVITE may have left a call that nobody can end: without an ACK it lasts
        # 32 s, and its BYE waits another 32 s for a reply.
        end, got = time.monotonic() + 75, None
        while got != 200 and time.monotonic() < end:
            time.sleep(1.1)
            c = Caller(gw.target)
            got = c.call(sdp([AUDIO]))
        check("an ordinary call is answered afterwards", got == 200 and c.hang_up() == 200, got)
    rc, san = gw.stop()
    check("exit 0 on SIGTERM, no sanitizer report", rc == 0 and not san, (rc, san))
    if check.fails:
        print(f"RESULT: FAIL ({len(check.fails)})  logs in {work}")
        sys.exit(1)
    shutil.rmtree(work, ignore_errors=True)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
