#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""What a caller's SDP may and may not do to the gateway.

pjsua opens a transport, two handles in a 64-handle I/O queue, for every audio or text
line of an offer that it could accept, and pjlib aborts the process when they run out. So
offers must be bounded, in new calls and inside a call, and ordinary ones must still work.

Abuse: the gateway must stay up and take an ordinary call afterwards.
  many-audio     INVITEs with 16 audio lines: 488 each
  many-text      one audio and 15 text lines: 488
  layouts        200 re-INVITEs whose audio moves between lines: some 491, never an abort
  many-reinvite  re-INVITEs alternating 16 lines and one: the 16 get 488
  no-offer       200 re-INVITEs without SDP, whose ACKs switch the audio off and on
  no-connection  switched-off media lines without a c= line, in INVITEs and re-INVITEs
  odd-answers    SDP that trips pjsua's own assertions, which a shipped build has off
  request-flood  OPTIONS, INFO, ... as fast as they are answered: 503, and no memory
  ended-flood    an ended call's caller floods it: the next caller can still hang up
A refused re-INVITE leaves the call up: its BYE gets 200.

Ordinary:
  offers         audio with video, with an SAVP alternative, with real-time text, and an
                 INVITE without SDP are all answered 200
  hold           audio flows both ways after a hold (sendonly, inactive) and its unhold,
                 and after the caller's RTP moves to another port

Each round has its own gateway, ports PORT..PORT+10, all at once. About 25 s.

  python3 test/media_changes.py [-b build/teaport-sip] [-p PORT]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import json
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
from brain_control_race import Checks, Gateway, bye, final  # noqa: E402
from ring_before_answer import Uac, h, status  # noqa: E402

AUDIO, TEXT, VIDEO = ("audio", "RTP/AVP 0"), ("text", "RTP/AVP 98"), ("video", "RTP/AVP 96")
SAVP = ("audio", "RTP/SAVP 0")
MSG_CONTROL, MSG_AUDIO_IN, MSG_AUDIO_OUT = 0x01, 0x20, 0x21


def sdp(lines, port=40000, version=1, direction="sendrecv"):
    """An offer with one m= line per entry of `lines`; None is a line switched off."""
    body = (f"v=0\r\no=- 1 {version} IN IP4 127.0.0.1\r\ns=-\r\n"
            "c=IN IP4 127.0.0.1\r\nt=0 0\r\n")
    for i, line in enumerate(lines):
        kind, proto = line or AUDIO
        body += f"m={kind} {port + 2 * i if line else 0} {proto}\r\n"
        body += {"audio": f"a={direction}\r\n", "text": "a=rtpmap:98 t140/1000\r\n",
                 "video": "a=rtpmap:96 H264/90000\r\n"}[kind]
    return body


class Caller(Uac):
    cseq = 1
    ok = None

    def call(self, body):
        """INVITE with `body` ("" for none); ACKs the final response and returns it."""
        self.send(self.head("INVITE", 1)
                  + ("Content-Type: application/sdp\r\n" if body else "")
                  + f"Content-Length: {len(body)}\r\n\r\n{body}")
        r = self.until(final, 5, [])
        if status(r) == 200:
            self.ok = r
            if body:
                self.ack(h(r[1], "to"), r)
            else:
                self.ack_with(r, 1, sdp([AUDIO]))
        elif r:
            self.ack(h(r[1], "to"))
        return status(r)

    def ack_with(self, r, cseq, body):
        """ACK a 2xx whose SDP was the gateway's offer, with the answer `body`."""
        self.branch = re.sub(r"\W", "", f"ack{cseq}{self.ftag}")
        self.send(self.head("ACK", cseq, to=h(r[1], "to"),
                            ruri=re.search(r"<([^>]+)>", h(self.ok[1], "contact")).group(1))
                  + f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}")

    def reinvite(self, body, answer=None):
        self.cseq += 1
        branch = self.in_dialog("INVITE", self.cseq, self.ok, body)
        r = self.until(lambda m: final(m) and h(m[1], "cseq").startswith(f"{self.cseq} "), 5, [])
        if status(r) == 200:
            if answer:
                self.ack_with(r, self.cseq, answer)
            else:
                self.ack(h(r[1], "to"), r, self.cseq)
        elif r:  # a refusal's ACK is part of its transaction
            self.branch = branch
            self.ack(h(r[1], "to"), None, self.cseq)
        return r

    def hang_up(self):
        return status(bye(self, self.ok, self.cseq + 1))


def tally(codes):
    return {c: codes.count(c) for c in sorted(set(codes), key=str)}


def many_lines(gw, check, label, lines):
    codes = []
    for _ in range(6):
        c = Caller(gw.target)
        codes.append(c.call(sdp(lines)))
        if c.ok:
            c.hang_up()
    check(f"{label}: {len(lines)}-line offers are refused 488", codes == [488] * 6, codes)


def churn(gw, check, label, n, step, expect):
    """`n` re-INVITEs, step(i) giving each one's SDP and its ACK's; then the BYE."""
    c = Caller(gw.target)
    if not check(f"{label}: the call is answered", c.call(sdp([AUDIO])) == 200):
        return
    codes = []
    for i in range(n):
        r = c.reinvite(*step(i))
        codes.append(status(r))
        if r is None or not gw.alive():
            break
    check(f"{label}: {n} re-INVITEs are answered {' or '.join(map(str, expect))}",
          len(codes) == n and set(codes) == set(expect), tally(codes))
    check(f"{label}: the call survives and ends on its BYE",
          gw.alive() and c.hang_up() == 200)


def layouts(gw, check):
    churn(gw, check, "layouts", 200,
          lambda i: (sdp([VIDEO] * ((i + 1) % 4) + [AUDIO], version=i + 2),), (200, 491))


def many_reinvite(gw, check):
    churn(gw, check, "many-reinvite", 12,
          lambda i: (sdp([AUDIO] * (1 if i % 2 else 16), version=i + 2),), (200, 488))


def no_offer(gw, check):
    churn(gw, check, "no-offer", 200,
          lambda i: (None, sdp([AUDIO if i % 2 else None], version=i + 2)), (200, 491))


def raw_sdp(version, *media, conn=True):
    """An SDP whose m= lines are given as they are."""
    return ("v=0\r\n" f"o=- 1 {version} IN IP4 127.0.0.1\r\n" "s=-\r\n"
            + ("c=IN IP4 127.0.0.1\r\n" if conn else "") + "t=0 0\r\n"
            + "".join(f"{m}\r\n" for m in media))


ON, OFF = "m=audio 40000 RTP/AVP 0", "m=audio 0 RTP/AVP 0"
ON_CONN = ON + "\r\nc=IN IP4 127.0.0.1"


def no_connection(gw, check):
    for name, media, want in (("only an audio line that is off", [OFF], 488),
                              ("audio off, then on", [OFF, ON_CONN], 200),
                              ("audio on, video off", [ON_CONN, "m=video 0 RTP/AVP 96"], 200)):
        c = Caller(gw.target)
        got = c.call(raw_sdp(1, *media, conn=False))
        check(f"no-connection: {name}: {want}", got == want and gw.alive(), got)
        if c.ok:
            r = c.reinvite(raw_sdp(2, *media, conn=False))
            check(f"no-connection: {name}: again as a re-INVITE", status(r) == 200 and gw.alive(), r)
            c.hang_up()


def odd_answers(gw, check):
    app_off = "m=application 0 UDP/BFCP *"
    for name, first, steps in (
            ("AUDIO in capitals", [ON, "m=AUDIO 40002 RTP/AVP 0"], [(None, [ON])]),
            ("an answer without media", [ON], [(None, []), ([ON, app_off], None), (None, [ON])]),
            ("an answer to a video line", ["m=video 1 UDP/TLS/RTP/SAVPF 8", "m=audio 40002 RTP/AVPF 0"],
             [(None, [ON])])):
        c = Caller(gw.target)
        codes = [c.call(raw_sdp(1, *first))]
        for i, (offer, answer) in enumerate(steps):
            codes.append(status(c.reinvite(offer and raw_sdp(i + 2, *offer),
                                           None if answer is None else raw_sdp(i + 2, *answer))))
        time.sleep(1)  # pjsua looks at the codecs again a little later
        check(f"odd-answers: {name}: the gateway goes on", codes == [200] * len(codes)
              and gw.alive() and c.hang_up() == 200, codes)
        if not gw.alive():
            return


def request_flood(gw, check):
    """A third of it has a wrong Call-ID, and a third the call's To tag in random case: pjsip
    matches a dialog by its tags alone, in any case."""
    def rss():
        with open(f"/proc/{gw.proc.pid}/status") as f:
            return next(int(line.split()[1]) for line in f if line.startswith("VmRSS")) / 1024
    c = Caller(gw.target)
    if not check("request-flood: the call is answered", c.call(sdp([AUDIO])) == 200):
        return
    before, codes, call_id = rss(), [], c.call_id
    start = time.monotonic()
    while time.monotonic() < start + 6 and gw.alive():
        part = int(time.monotonic() - start) // 2
        c.call_id = f"x{call_id}" if part == 1 else call_id
        ok = c.ok
        if part >= 2:
            to = re.sub(r"(?<=;tag=).*", lambda m: "".join(
                random.choice((x.lower(), x.upper())) for x in m.group(0)), h(ok[1], "to"))
            ok = (ok[0], {**ok[1], "to": [to]}, ok[2])
        c.cseq += 1
        c.in_dialog(("OPTIONS", "INFO", "UPDATE", "FOO")[c.cseq % 4], c.cseq, ok, None)
        r = c.until(lambda m: h(m[1], "cseq").startswith(f"{c.cseq} "), 1, [])
        codes.append(status(r))
    grown = rss() - before
    c.call_id = call_id
    got = tally(codes)
    # The cap is for any one second, so each of the two capped stretches of 2 s can hold the
    # edges of three: 60.
    check("request-flood: beyond 20 a second refused 503, with a wrong Call-ID 481",
          got.get(503, 0) > 100 and got.get(481, 0) > 100 and None not in got
          and sum(got.values()) - got[503] - got[481] <= 120, got)
    if not gw.sanitized:  # a sanitizer holds on to freed memory
        check("request-flood: memory grows by less than 20 MB", grown < 20, f"{grown:.0f} MB")
    check("request-flood: the call still ends on its BYE", c.hang_up() == 200)


def ended_flood(gw, check):
    """Someone who has hung up floods the ended call: the next caller must not notice."""
    a, b = Caller(gw.target), Caller(gw.target)
    if not check("ended-flood: A is answered and hangs up",
                 a.call(sdp([AUDIO])) == 200 and a.hang_up() == 200):
        return
    a.cseq += 1
    if not check("ended-flood: B is answered", b.call(sdp([AUDIO])) == 200):
        return
    codes = []
    for i in range(10):
        for j in range(100):
            a.cseq += 1
            a.in_dialog(("BYE", "OPTIONS")[j % 2], a.cseq, a.ok)
        b.cseq += 1
        b.in_dialog(("UPDATE", "INFO")[i % 2], b.cseq, b.ok)
        codes.append(status(b.until(lambda m: h(m[1], "cseq").startswith(f"{b.cseq} "), 2, [])))
        time.sleep(0.1)
    check("ended-flood: B's requests are not refused 503", None not in codes and 503 not in codes,
          tally(codes))
    got = b.hang_up()
    check("ended-flood: B's BYE is answered 200", got == 200, got)


def offers(gw, check):
    for name, body in (("audio and video", sdp([AUDIO, VIDEO])),
                       ("audio, RTP/AVP and RTP/SAVP", sdp([AUDIO, SAVP])),
                       ("audio and real-time text", sdp([AUDIO, TEXT])),
                       ("no SDP", "")):
        c = Caller(gw.target)
        check(f"offers: {name} is answered 200", c.call(body) == 200)
        if c.ok:
            check(f"offers: {name} ends on its BYE", c.hang_up() == 200)
        time.sleep(0.3)


class Audio:
    """Loud audio both ways: from the brain's socket, and from one of two RTP sockets."""

    def __init__(self, gw):
        self.brain = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.brain.connect(gw.sock)
        self.rtp = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
        for r in self.rtp:
            r.bind(("127.0.0.1", 0))
            r.setblocking(False)
        self.brain.setblocking(False)
        self.use, self.dest, self.done, self.stream = 0, None, False, 0
        self.at_brain, self.at_caller = 0, [0, 0]
        threading.Thread(target=self._run, daemon=True).start()

    def port(self, i):
        return self.rtp[i].getsockname()[1]

    def _run(self):
        loud = struct.pack("<320h", *[8000 if (i // 20) % 2 else -8000 for i in range(320)])
        ulaw = bytes(0x10 if (i // 10) % 2 else 0x90 for i in range(160))
        seq = 0
        while not self.done:
            if self.dest:
                self.rtp[self.use].sendto(struct.pack("!BBHII", 0x80, 0, seq & 0xFFFF, seq * 160,
                                                      77 + self.use) + ulaw, self.dest)
            try:
                self.brain.send(struct.pack("<BI", MSG_AUDIO_OUT, self.stream) + loud)
            except OSError:
                pass
            for i, sock in enumerate(self.rtp):
                for d in self._drain(sock):
                    self.at_caller[i] += len(set(d[12:])) > 1
            for d in self._drain(self.brain):
                if d[0] == MSG_AUDIO_IN:
                    self.at_brain += max(map(abs, struct.unpack(f"<{(len(d) - 5) // 2}h", d[5:]))) > 1000
                elif d[0] == MSG_CONTROL:
                    m = json.loads(d[1:])
                    self.stream = m.get("stream", self.stream)
            seq += 1
            time.sleep(0.02)

    @staticmethod
    def _drain(sock):
        while True:
            try:
                d = sock.recv(4096)
            except OSError:
                return
            if not d:
                return
            yield d


def hold(gw, check):
    audio, c = Audio(gw), Caller(gw.target)
    if not check("hold: the call is answered", c.call(sdp([AUDIO], audio.port(0))) == 200):
        return
    # name, the caller's RTP socket, its direction, audio expected at (brain, caller)
    for n, (name, use, direction, want) in enumerate((
            ("the call", 0, None, (True, True)),
            ("hold (sendonly)", 0, "sendonly", (None, False)),
            ("unhold", 0, "sendrecv", (True, True)),
            ("hold (inactive)", 0, "inactive", (False, False)),
            ("unhold again", 0, "sendrecv", (True, True)),
            ("a new RTP port", 1, "sendrecv", (True, True)))):
        r = c.ok if direction is None else c.reinvite(sdp([AUDIO], audio.port(use), n + 2, direction))
        if not check(f"hold: {name}: 200", status(r) == 200, r and r[0]):
            break
        audio.use = use
        audio.dest = ("127.0.0.1", int(re.search(r"m=audio (\d+)", r[2]).group(1)))
        time.sleep(0.7)
        audio.at_brain, audio.at_caller = 0, [0, 0]
        time.sleep(1.5)  # 75 frames
        got = (audio.at_brain, audio.at_caller[use])
        for side, heard, expect in zip(("caller to brain", "brain to caller"), got, want):
            if expect is not None:
                check(f"hold: {name}: {'audio' if expect else 'silence'}, {side}",
                      heard > 40 if expect else heard < 5, f"{heard} loud frames of 75")
    check("hold: the call ends on its BYE", c.hang_up() == 200)
    audio.done = True


ROUNDS = (
    ("many-audio", lambda gw, check: many_lines(gw, check, "many-audio", [AUDIO] * 16)),
    ("many-text", lambda gw, check: many_lines(gw, check, "many-text", [AUDIO] + [TEXT] * 15)),
    ("layouts", layouts),
    ("many-reinvite", many_reinvite),
    ("no-offer", no_offer),
    ("no-connection", no_connection),
    ("odd-answers", odd_answers),
    ("request-flood", request_flood),
    ("ended-flood", ended_flood),
    ("offers", offers),
    ("hold", hold),
)


def run_round(args, work, check, i, name, body):
    gw = Gateway(args.binary, work, name, args.port + i, {},
                 conf_extra="auto_answer = true\naec = false\n")
    with open(args.binary, "rb") as f:
        gw.sanitized = b"__asan_init" in f.read()
    try:
        if not check(f"{name}: gateway up", os.path.exists(gw.sock)):
            return
        body(gw, check)
        if check(f"{name}: the gateway is still up", gw.alive()):
            time.sleep(1.1)  # past the media window
            c = Caller(gw.target)
            check(f"{name}: an ordinary call is answered afterwards",
                  c.call(sdp([AUDIO])) == 200 and c.hang_up() == 200)
    finally:
        rc, san = gw.stop()
        check(f"{name}: exit 0 on SIGTERM, no sanitizer report", rc == 0 and not san, (rc, san))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5110)
    args = ap.parse_args()
    if args.port <= 5060 < args.port + len(ROUNDS):
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="media-")
    check = Checks()
    threads = [threading.Thread(target=run_round, args=(args, work, check, i, *r))
               for i, r in enumerate(ROUNDS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if check.fails:
        print(f"RESULT: FAIL ({len(check.fails)})  logs in {work}")
        sys.exit(1)
    shutil.rmtree(work, ignore_errors=True)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
