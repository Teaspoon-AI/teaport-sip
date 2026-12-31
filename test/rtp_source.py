#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""A call's audio comes from, and goes to, the address its SDP names, and no other.

The far end and a stranger send RTP and RTCP to the gateway's media ports from different
loopback addresses, each at its own loudness, so that what reaches the brain says whose it is.

  stranger   the stranger sends before the far end has, together with it, and while it
             pauses: the brain hears only the far end, only the far end gets our RTP and
             RTCP, and the log names the stranger once
  port       the far end's own address, another port than its SDP's: heard, and followed
  moved      a re-INVITE, then an UPDATE, move the media to another address: that one is
             heard from then on and the one before is not; nobody is on hold at 0.0.0.0
  any        rtp_source = any: the stranger is heard and gets our audio, as pjmedia has it

Before the filter, `stranger`, `port` and `moved` heard the stranger, or sent it our
audio or RTCP.
Each round has its own gateway, ports PORT..PORT+3, all at once. About 15 s.

  python3 test/rtp_source.py [-b build/teaport-sip] [-p PORT]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import json
import os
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
from media_changes import Caller  # noqa: E402
from ring_before_answer import h, status  # noqa: E402

FAR, FAR2, FAR3, STRANGER = "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.66"
MSG_CONTROL, MSG_AUDIO_IN, MSG_AUDIO_OUT = 0x01, 0x20, 0x21
QUIET, LOUD = 0x30, 0x00  # mu-law: about 4000 (the far end) and 32000 (the stranger)


def sdp(ip, port, version=1):
    return (f"v=0\r\no=- 1 {version} IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n"
            f"m=audio {port} RTP/AVP 0\r\na=sendrecv\r\n")


class End:
    """An RTP socket and the RTCP one on the next port."""

    def __init__(self, ip, level):
        self.ip, self.level = ip, level
        self.sending = False
        self.rtp_in = self.rtcp_in = self.seq = 0
        while True:
            self.rtp, self.rtcp = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                                   for _ in range(2))
            self.rtp.bind((ip, 0))
            self.port = self.rtp.getsockname()[1]
            try:
                self.rtcp.bind((ip, self.port + 1))
                break
            except (OSError, OverflowError):
                self.rtp.close()
                self.rtcp.close()
        self.rtp.setblocking(False)
        self.rtcp.setblocking(False)

    def tick(self, dest):
        if self.sending and dest:
            ssrc = int.from_bytes(socket.inet_aton(self.ip), "big") + self.port
            audio = bytes(self.level | (0x80 if (i // 10) % 2 else 0) for i in range(160))
            self.rtp.sendto(struct.pack("!BBHII", 0x80, 0, self.seq & 0xFFFF, self.seq * 160,
                                        ssrc & 0xFFFFFFFF) + audio, dest)
            if self.seq % 10 == 0:  # an empty receiver report
                self.rtcp.sendto(struct.pack("!BBHI", 0x80, 201, 1, ssrc & 0xFFFFFFFF),
                                 (dest[0], dest[1] + 1))
            self.seq += 1
        self.rtp_in += drain(self.rtp)
        self.rtcp_in += drain(self.rtcp)


def drain(sock):
    n = 0
    while True:
        try:
            sock.recv(4096)
        except OSError:
            return n
        n += 1


class Audio:
    """The brain, which speaks all the time, and the RTP ends, on a 20 ms clock."""

    def __init__(self, gw, *ends):
        self.brain = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.brain.connect(gw.sock)
        self.brain.setblocking(False)
        self.ends, self.dest, self.stream, self.done = ends, None, 0, False
        self.far = self.stranger = 0  # frames at the brain
        threading.Thread(target=self._run, daemon=True).start()

    def answered(self, r):
        self.dest = ("127.0.0.1", int(re.search(r"m=audio (\d+)", r[2]).group(1)))

    def _run(self):
        loud = struct.pack("<320h", *[8000 if (i // 20) % 2 else -8000 for i in range(320)])
        while not self.done:
            for e in self.ends:
                e.tick(self.dest)
            try:
                self.brain.send(struct.pack("<BI", MSG_AUDIO_OUT, self.stream) + loud)
            except OSError:
                pass
            while True:
                try:
                    d = self.brain.recv(4096)
                except OSError:
                    break
                if not d:
                    break
                if d[0] == MSG_AUDIO_IN:
                    peak = max(map(abs, struct.unpack(f"<{(len(d) - 5) // 2}h", d[5:])))
                    self.stranger += peak > 16000
                    self.far += 1000 < peak <= 16000
                elif d[0] == MSG_CONTROL:
                    self.stream = json.loads(d[1:]).get("stream", self.stream)
            time.sleep(0.02)

    def listen(self, seconds, settle=0.5):
        """Forget what came so far (after `settle`), then count for `seconds`."""
        time.sleep(settle)
        self.far = self.stranger = 0
        for e in self.ends:
            e.rtp_in = e.rtcp_in = 0
        time.sleep(seconds)


def expect(check, label, audio, heard, to):
    """After 1 s or more of listen(): whom the brain heard ("far", "stranger" or None), and
    the one end that got our RTP (None: nobody)."""
    got = {"far": audio.far, "stranger": audio.stranger}
    check(f"{label}: the brain hears {heard or 'nobody'}",
          all(n > 25 if who == heard else n == 0 for who, n in got.items()), got)
    rtp = [(e.ip, e.port, e.rtp_in) for e in audio.ends]
    check(f"{label}: our audio goes to {to.ip if to else 'nobody'}",
          all(e.rtp_in > 25 if e is to else e.rtp_in == 0 for e in audio.ends), rtp)


def start(gw, check, label, *ends):
    """A call whose SDP names the first of `ends`."""
    audio, c = Audio(gw, *ends), Caller(gw.target)
    if not check(f"{label}: the call is answered", c.call(sdp(ends[0].ip, ends[0].port)) == 200):
        return None, None
    audio.answered(c.ok)
    return audio, c


def stranger(gw, check):
    far, other = End(FAR, QUIET), End(STRANGER, LOUD)
    other.sending = True
    audio, c = start(gw, check, "stranger", far, other)
    if not c:
        return
    audio.listen(1)
    expect(check, "stranger: before the far end sends", audio, None, far)
    far.sending = True
    audio.listen(6.5)  # RTCP goes out every 5 s or so
    expect(check, "stranger: together with the far end", audio, "far", far)
    check("stranger: our RTCP goes to the far end only", far.rtcp_in > 0 and other.rtcp_in == 0,
          (far.rtcp_in, other.rtcp_in))
    far.sending = False
    audio.listen(1)
    expect(check, "stranger: while the far end pauses", audio, None, far)
    far.sending = True
    audio.listen(1)
    expect(check, "stranger: the far end again", audio, "far", far)
    check("stranger: the call ends on its BYE", c.hang_up() == 200)
    check("stranger: the total is logged", gw.wait_log("packets in all from addresses", 5))
    lines = [x for x in gw.text().splitlines() if "dropping" in x]
    check("stranger: one log line, with its address, the SDP's and the key",
          len(lines) == 1 and f"from {STRANGER}:" in lines[0] and f"({FAR})" in lines[0]
          and "rtp_source = any" in lines[0], lines)
    audio.done = True


def port(gw, check):
    far, moved, other = End(FAR, QUIET), End(FAR, QUIET), End(STRANGER, LOUD)
    audio, c = start(gw, check, "port", far, moved, other)
    if not c:
        return
    far.sending = other.sending = True
    audio.listen(1)
    expect(check, "port: the SDP's port", audio, "far", far)
    far.sending, moved.sending = False, True
    audio.listen(6.5, settle=1)
    expect(check, "port: another port of the far end", audio, "far", moved)
    check("port: our RTCP follows it", moved.rtcp_in > 0 and far.rtcp_in == other.rtcp_in == 0,
          (far.rtcp_in, moved.rtcp_in, other.rtcp_in))
    check("port: the call ends on its BYE", c.hang_up() == 200)
    audio.done = True


def moved_media(gw, check):
    # The one that moved away plays the stranger: it sends on, loud.
    a, b, d = End(FAR, QUIET), End(FAR2, QUIET), End(FAR3, QUIET)
    audio, c = start(gw, check, "moved", a, b, d)
    if not c:
        return
    a.sending = True
    audio.listen(1)
    expect(check, "moved: the first address", audio, "far", a)

    r = c.reinvite(sdp(b.ip, b.port, 2))
    if not check("moved: the re-INVITE is answered 200", status(r) == 200, r and r[0]):
        return
    audio.answered(r)
    a.level, b.sending = LOUD, True
    audio.listen(1)
    expect(check, "moved: after the re-INVITE", audio, "far", b)

    c.cseq += 1
    c.in_dialog("UPDATE", c.cseq, c.ok, sdp(d.ip, d.port, 3))
    r = c.until(lambda m: h(m[1], "cseq").startswith(f"{c.cseq} "), 5, [])
    if not check("moved: the UPDATE is answered 200", status(r) == 200, r and r[0]):
        return
    audio.answered(r)
    b.level, d.sending = LOUD, True
    audio.listen(1)
    expect(check, "moved: after the UPDATE", audio, "far", d)
    check("moved: late packets from the address before are no news", f"from {b.ip}:" not in gw.text())
    check("moved: one that never stops is", gw.wait_log(f"dropping RTP from {b.ip}:", 5))

    r = c.reinvite(sdp("0.0.0.0", d.port, 4))
    check("moved: hold at 0.0.0.0 is answered 200", status(r) == 200, r and r[0])
    d.sending = False
    audio.listen(1)
    expect(check, "moved: on hold at 0.0.0.0", audio, None, None)
    r = c.reinvite(sdp(d.ip, d.port, 5))
    if check("moved: the unhold is answered 200", status(r) == 200, r and r[0]):
        audio.answered(r)
        d.sending = True
        audio.listen(1)
        expect(check, "moved: after the hold", audio, "far", d)
    check("moved: the call ends on its BYE", c.hang_up() == 200)
    audio.done = True


def any_source(gw, check):
    far, other = End(FAR, QUIET), End(STRANGER, LOUD)
    other.sending = True
    audio, c = start(gw, check, "any", far, other)
    if not c:
        return
    audio.listen(1)
    expect(check, "any: the only one that sends", audio, "stranger", other)
    check("any: nothing is dropped, and the start says so",
          "dropping" not in gw.text() and "[rtp] rtp_source = any" in gw.text())
    check("any: the call ends on its BYE", c.hang_up() == 200)
    audio.done = True


ROUNDS = (("stranger", stranger, ""), ("port", port, "rtp_source = sdp\n"),
          ("moved", moved_media, ""), ("any", any_source, "rtp_source = any\n"))


def run_round(args, work, check, i, name, body, conf):
    gw = Gateway(args.binary, work, name, args.port + i, {},
                 conf_extra="auto_answer = true\naec = false\n" + conf)
    try:
        if check(f"{name}: gateway up", os.path.exists(gw.sock)):
            body(gw, check)
            check(f"{name}: the gateway is still up", gw.alive())
    finally:
        rc, san = gw.stop()
        check(f"{name}: exit 0 on SIGTERM, no sanitizer report", rc == 0 and not san, (rc, san))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5140)
    args = ap.parse_args()
    if args.port <= 5060 < args.port + len(ROUNDS):
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="rtpsrc-")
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
