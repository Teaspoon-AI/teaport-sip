#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""No call holds the one line for good: ring_timeout, media_timeout, max_call_time.

Each round has its own gateway with limits of a few seconds, ports PORT..., all at once:

  ring       a call the brain does not answer is refused 480; an answered one is not cut
  no-media   a call that never sends anything is hung up; so is one that stops sending
  media      RTP, comfort noise alone, and RTCP alone each keep a call up
  hold       a call on hold (sendonly, inactive, c=0.0.0.0) may be silent; after the unhold
             it may not
  max        a call is hung up at max_call_time while audio flows, on hold, and un-ACKed
  no-ack     with every limit off a silent call stays up, but pjsip itself gives up on a
             caller who never ACKs, after 32 s
  races      the caller, or the brain, ends the call just as the limit does
  shutdown   SIGTERM around the moment a limit is due

After every call that a limit ended: the brain got one `disconnected`, the log has one line
naming the limit, and the next caller gets through. Before the limits, all but media, hold's
first half and no-ack failed: the line stayed busy. About 40 s.

  python3 test/call_limits.py [-b build/teaport-sip] [-p PORT]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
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
from brain_control_race import Brain, Checks, Gateway, answer, final, ring  # noqa: E402
from media_changes import AUDIO, Caller, sdp  # noqa: E402
from ring_before_answer import h, status  # noqa: E402

LIMIT = 3
SLACK = 2.5  # the limits are checked once a second, and the machine may be busy


class Media:
    """The caller's RTP and RTCP sockets (a port and the next), sending what `mode` says."""

    def __init__(self):
        while True:
            self.rtp, self.rtcp = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                                   for _ in range(2))
            self.rtp.bind(("127.0.0.1", 0))
            self.port = self.rtp.getsockname()[1]
            try:
                self.rtcp.bind(("127.0.0.1", self.port + 1))
                break
            except (OSError, OverflowError):
                self.close()
        self.mode, self.dest, self.done = None, 0, False
        threading.Thread(target=self._run, daemon=True).start()

    def close(self):
        self.done = True
        self.rtp.close()
        self.rtcp.close()

    def to(self, ok):
        self.dest = int(re.search(r"m=audio (\d+)", ok[2]).group(1))

    def _run(self):
        seq, ssrc = 0, 77
        while not self.done:
            seq += 1
            mode, pause = self.mode, 0.02
            try:
                if mode in ("rtp", "noise"):
                    pt, body = (0, b"\xff" * 160) if mode == "rtp" else (13, b"\x40")
                    pause = 0.02 if mode == "rtp" else 1.5
                    self.rtp.sendto(struct.pack("!BBHII", 0x80, pt, seq & 0xFFFF, seq * 160, ssrc)
                                    + body, ("127.0.0.1", self.dest))
                elif mode == "rtcp":  # a receiver report on the gateway's audio, and an SDES
                    pause = 1.5
                    self.rtcp.sendto(struct.pack("!BBHIIIIIII", 0x81, 201, 7, ssrc, 1, 0, seq, 0, 0, 0)
                                     + struct.pack("!BBHIBB2s", 0x81, 202, 2, ssrc, 1, 1, b"x\0"),
                                     ("127.0.0.1", self.dest + 1))
            except OSError:
                pass
            end = time.monotonic() + pause
            while self.mode == mode and time.monotonic() < end:
                time.sleep(0.02)


class Round:
    def __init__(self, args, work, check, name, port, conf, env=None):
        self.name, self.checks = name, check
        self.gw = Gateway(args.binary, work, name, port, env or {},
                          conf_extra="aec = false\n" + conf)
        self.up = self.check("gateway up", os.path.exists(self.gw.sock))
        self.brain = Brain(self.gw.sock) if self.up else None

    def check(self, what, ok, detail=""):
        return self.checks(f"{self.name}: {what}", ok, detail)

    def call(self, what, mode=None):
        """An answered call (auto_answer). Returns the caller and its media."""
        c, m = Caller(self.gw.target), Media()
        got = c.call(sdp([AUDIO], m.port))
        self.check(f"{what}: the call is answered", got == 200, got)
        if c.ok:
            m.to(c.ok)
            m.mode = mode
        c.media, c.t0 = m, time.monotonic()
        return c, m

    @staticmethod
    def hush(c):
        """Stop sending for a call that is over: its RTP port in the gateway can be another
        round's gateway's by now, which would take the packets for its own caller's."""
        if getattr(c, "media", None):
            c.media.mode = None

    def hang_up(self, c):
        self.hush(c)
        return c.hang_up() == 200

    def disconnected(self, c, timeout):
        return self.brain.wait(lambda m: m.get("call_id") == c.call_id
                               and m.get("state") == "disconnected", timeout)

    def stays(self, c, what, secs):
        """`c` is not ended for `secs`."""
        end = c.until(lambda m: m[0].startswith("BYE"), secs, [])
        self.check(f"{what}: the call stays up", end is None and self.gw.alive()
                   and "disconnected" not in self.brain.states(c.call_id))

    def cut(self, c, what, key, since, limit=LIMIT, bye=True):
        """The limit `key` ends `c`, `limit` s after `since`."""
        self.check(f"{what}: the brain gets its disconnected",
                   self.disconnected(c, since + limit + SLACK - time.monotonic()) is not None,
                   self.brain.states(c.call_id))
        took = time.monotonic() - since
        self.hush(c)
        self.check(f"{what}: after about {limit} s", limit - 0.3 <= took <= limit + SLACK, took)
        if bye:
            self.check(f"{what}: the caller gets a BYE",
                       c.until(lambda m: m[0].startswith("BYE"), 2, []) is not None)
        time.sleep(0.1)
        self.check(f"{what}: one disconnected", self.brain.states(c.call_id).count("disconnected") == 1)
        lines = [x for x in self.gw.text().splitlines()
                 if x.startswith(f"[call] {c.call_id} ") and re.search(r"hung up|refused", x)]
        self.check(f"{what}: one log line, naming {key}",
                   len(lines) == 1 and f"({key})" in lines[0], lines)

    def end(self):
        if self.brain:
            self.brain.close()
        rc, san = self.gw.stop()
        self.check("exit 0 on SIGTERM, no sanitizer report", rc == 0 and not san, (rc, san))


def ring_round(r):
    a = Caller(r.gw.target)
    t0 = time.monotonic()
    r.check("A rings", ring(a) is not None)
    fin = a.until(final, LIMIT + SLACK, [])
    r.check("A is refused 480", status(fin) == 480, fin and fin[0])
    if fin:
        a.ack(h(fin[1], "to"))
    r.cut(a, "A", "ring_timeout", t0, bye=False)
    r.check("A was never confirmed", "confirmed" not in r.brain.states(a.call_id))
    b = Caller(r.gw.target)
    r.check("the next caller rings", ring(b) is not None)
    time.sleep(LIMIT - 1.5)
    b.ok = answer(r.brain, b, r.checks, "ring: the next caller")
    if b.ok:
        r.stays(b, "answered in time", LIMIT + SLACK)
        r.check("...and ends on its BYE", r.hang_up(b))


def no_media_round(r):
    a, _ = r.call("never sends")
    r.cut(a, "never sends", "media_timeout", a.t0)
    b, m = r.call("stops sending (the next caller)", "rtp")
    r.stays(b, "while it sends", LIMIT + 1.5)
    m.mode, t0 = None, time.monotonic()
    r.cut(b, "stops sending", "media_timeout", t0)
    c, m = r.call("the next caller", "rtp")
    r.check("the next caller: ends on its BYE", r.hang_up(c))


def media_round(r):
    c, m = r.call("media")
    for mode in ("rtp", "noise", "rtcp"):
        m.mode = mode
        r.stays(c, mode, LIMIT + SLACK)
    r.check("the call ends on its BYE", r.hang_up(c))


def hold_round(r):
    c, m = r.call("hold", "rtp")
    version = 1
    for how in ("sendonly", "inactive", "0.0.0.0"):
        version += 1
        body = sdp([AUDIO], m.port, version, how if how[0] != "0" else "sendrecv")
        if how[0] == "0":
            body = body.replace("c=IN IP4 127.0.0.1", "c=IN IP4 0.0.0.0")
        r.check(f"{how}: 200", status(c.reinvite(body)) == 200)
        m.mode = None
        r.stays(c, f"{how}, silent", LIMIT + SLACK)
    version += 1
    ok = c.reinvite(sdp([AUDIO], m.port, version))
    t0 = time.monotonic()
    r.check("unhold: 200", status(ok) == 200)
    m.to(ok)
    m.mode = "rtp"
    r.stays(c, "unhold, sending", LIMIT + 1)
    m.mode, t0 = None, time.monotonic()
    r.cut(c, "unhold, silent", "media_timeout", t0)


def max_round(r):
    a, _ = r.call("audio flowing", "rtp")
    r.cut(a, "audio flowing", "max_call_time", a.t0)
    b, m = r.call("on hold (the next caller)", "rtp")
    r.check("on hold: 200", status(b.reinvite(sdp([AUDIO], m.port, 2, "inactive"))) == 200)
    r.cut(b, "on hold", "max_call_time", b.t0)
    c = Caller(r.gw.target)
    c.invite()
    r.check("never ACKs: 200", status(c.until(final, 5, [])) == 200)
    r.cut(c, "never ACKs", "max_call_time", time.monotonic(), bye=False)  # the BYE waits for the ACK
    d, _ = r.call("the next caller", "rtp")
    r.check("the next caller: ends on its BYE", r.hang_up(d))


def no_ack_round(r):
    c, _ = r.call("limits off, silent")
    r.stays(c, "limits off, silent", 5)
    r.check("limits off: ends on its BYE", r.hang_up(c))
    a = Caller(r.gw.target)
    a.invite()
    r.check("never ACKs: 200", status(a.until(final, 5, [])) == 200)
    t0 = time.monotonic()
    r.check("never ACKs: pjsip sends the BYE",
            a.until(lambda m: m[0].startswith("BYE"), 36, []) is not None)
    took = time.monotonic() - t0
    r.check("never ACKs: after about 32 s", 30 < took < 35, took)
    r.check("never ACKs: the brain gets its disconnected", r.disconnected(a, 3) is not None)
    d, _ = r.call("the next caller")
    r.check("the next caller: ends on its BYE", r.hang_up(d))


def races_round(r):
    """ring_timeout = 1, max_call_time = 1. The gateway looks once a second, so the first call
    tells when; each later one is ended by someone else within 30 ms of the look that is due."""
    bad = []
    a = Caller(r.gw.target)
    r.check("a first call rings", ring(a) is not None)
    r.check("...and is refused", r.disconnected(a, 1 + SLACK) is not None)
    tick = time.monotonic()
    a.ack(h(a.until(final, 3, [])[1], "to"))
    for i in range(16):
        c, t0 = Caller(r.gw.target), time.monotonic()
        if not ring(c):
            bad.append((i, "does not ring"))
            break
        kind = ("cancel", "brain refuses", "bye", "brain hangs up")[i % 4]
        if i % 4 >= 2:
            r.brain.send({"type": "call.answer", "call_id": c.call_id})
            c.ok = c.until(final, 5, [])
            if status(c.ok) != 200:
                bad.append((i, "not answered"))
                break
            c.ack(h(c.ok[1], "to"), c.ok)
        while tick < t0 + 1:
            tick += 1
        if r.disconnected(c, tick + random.uniform(-0.03, 0.03) - time.monotonic()):
            tick = time.monotonic()  # the limit was first; its clock runs a little slow
        if kind == "cancel":
            c.cancel()
        elif kind == "bye":
            c.in_dialog("BYE", 2, c.ok)
        else:
            r.brain.send({"type": "call.hangup", "call_id": c.call_id})
        if not r.disconnected(c, 3):
            bad.append((i, kind, "no disconnected"))
        if i % 4 < 2:
            fin = c.until(final, 3, [])
            if status(fin) not in (480, 487, 603):
                bad.append((i, kind, fin and fin[0]))
            if fin:
                c.ack(h(fin[1], "to"))
        else:
            c.until(lambda m: "BYE" in h(m[1], "cseq"), 3, [])
        if r.brain.states(c.call_id).count("disconnected") != 1:
            bad.append((i, kind, r.brain.states(c.call_id)))
        if not r.gw.alive():
            bad.append((i, kind, "the gateway died"))
            break
    r.check("each call ends once and the next one rings", not bad, bad)
    n = len(re.findall(r"\((?:ring_timeout|max_call_time)\)", r.gw.text())) - 1
    print(f"      races: a limit was first in {n} of 16", flush=True)


def shutdown_round(args, work, check, port):
    """The limit is due at a tick, so stop at different moments around it."""
    for i, wait in enumerate((0.2, 1.0, 1.5, 2.0)):
        r = Round(args, work, check, f"shutdown-{wait}s", port,
                  "auto_answer = true\nmedia_timeout = 1\n")
        if r.up:
            c, _ = r.call("a silent call")
            threading.Thread(target=c.until, args=(lambda m: False, 5, []), daemon=True).start()
            time.sleep(wait)
        r.end()


AUTO = "auto_answer = true\n"
ROUNDS = (
    ("ring", ring_round, f"ring_timeout = {LIMIT}\nmedia_timeout = 0\n"),
    ("no-media", no_media_round, AUTO + f"media_timeout = {LIMIT}\n"),
    ("media", media_round, AUTO + f"media_timeout = {LIMIT}\n"),
    ("hold", hold_round, AUTO + f"media_timeout = {LIMIT}\n"),
    ("max", max_round, AUTO + f"media_timeout = 60\nmax_call_time = {LIMIT}\n"),
    ("no-ack", no_ack_round, AUTO + "ring_timeout = 0\nmedia_timeout = 0\nmax_call_time = 0\n"),
    ("races", races_round, "ring_timeout = 1\nmax_call_time = 1\n"),
)


def run_round(args, work, check, port, name, body, conf):
    r = Round(args, work, check, name, port, conf)
    try:
        if r.up:
            body(r)
            r.check("the gateway is still up", r.gw.alive())
    except Exception as e:  # noqa: BLE001 - a thread's exception must fail the test
        r.check("the round ran to its end", False, repr(e))
    finally:
        r.end()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5130)
    args = ap.parse_args()
    if args.port <= 5060 <= args.port + len(ROUNDS):
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="limits-")
    check = Checks()
    threads = [threading.Thread(target=run_round, args=(args, work, check, args.port + i, *x))
               for i, x in enumerate(ROUNDS)]
    threads.append(threading.Thread(target=shutdown_round,
                                    args=(args, work, check, args.port + len(ROUNDS))))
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
