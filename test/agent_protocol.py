#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""What docs/PROTOCOL.md promises an agent, checked over the brain socket against real calls.

  controls   call.answer/call.hangup without a proper call_id never touch the call that is up,
             and every message that is not acted on gets an `error`
  parties    a caller with huge or odd names still makes one JSON message of at most 2048 bytes
  playout    audio in pieces of any size, sent faster than it plays, or before the call's media
             is up, is all heard; audio.mark tells when; audio.clear stops it at once; on hold
             it waits
  streams    audio for a call that has ended is not heard by the next caller
  stall      a brain that stops reading misses audio, not events; one that lets even those
             pile up is disconnected, and told of the call in progress when it reconnects
  log_lines  a caller whose Call-ID, name and requests hold escapes and text of the gateway's
             own log: the brain gets the Call-ID as it is, the log one printable word
  hosts      the same for the host of a caller's Contact, which the gateway looks up for its BYE
  digits     DTMF as fast as RTP packets can be sent: 40 digits, then 10 a second, reach the
             brain and the log; the rest are counted; a digit after the flood gets through

    agent_protocol.py [-b BINARY] [-p PORT]      ports PORT..PORT+9, not 5060. About 15 s.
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
from media_changes import AUDIO, Caller, sdp  # noqa: E402
from ring_before_answer import h, status  # noqa: E402

CONTROL, AUDIO_IN, AUDIO_OUT = 0x01, 0x20, 0x21
LOUD = (struct.pack("<h", 8000) * 16 + struct.pack("<h", -8000) * 16) * 5  # 10 ms at 500 Hz


class Agent:
    def __init__(self, gw):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.connect(gw.sock)
        self.events, self.audio, self.longest = [], 0, 0

    def control(self, **msg):
        self.raw(json.dumps(msg))

    def raw(self, text):
        self.s.send(bytes([CONTROL]) + text.encode())

    def play(self, stream, pcm):
        self.s.send(struct.pack("<BI", AUDIO_OUT, stream) + pcm)

    def wait(self, pred, timeout=5):
        """The first event, old or new, that satisfies pred."""
        seen, end = 0, time.monotonic() + timeout
        while True:
            for e in self.events[seen:]:
                if pred(e):
                    return e
            seen = len(self.events)
            self.s.settimeout(max(0.001, end - time.monotonic()))
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                return None
            except OSError:
                d = b""
            if not d:
                return None
            if d[0] == CONTROL:
                self.longest = max(self.longest, len(d))
                self.events.append(json.loads(d[1:]))
            else:
                self.audio += 1

    def error(self, code, timeout=2):
        """Waits for the next error; True if it has this code."""
        e = self.wait(lambda m: m["type"] == "error" and not m.get("seen"), timeout)
        if e:
            e["seen"] = True
        return bool(e) and e["code"] == code

    def incoming(self, call_id):
        return self.wait(lambda m: m["type"] == "call.incoming" and m["call_id"] == call_id)

    def state(self, call_id, state, timeout=5):
        return self.wait(lambda m: m["type"] == "call.state" and m["call_id"] == call_id
                         and m["state"] == state, timeout)

    def mark(self, name, timeout):
        return self.wait(lambda m: m["type"] == "audio.mark" and m["name"] == name, timeout)


class Phone(Caller):
    """A caller that counts the 20 ms packets of sound it hears."""

    def __init__(self, target):
        super().__init__(target)
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp.bind(("127.0.0.1", 0))
        self.loud, self.last = 0, 0.0
        threading.Thread(target=self._hear, daemon=True).start()

    def _hear(self):
        while True:
            d = self.rtp.recv(2048)
            if len(set(d[12:])) > 1:
                self.loud += 1
                self.last = time.monotonic()

    def dial(self):
        """INVITE; the final answer comes later (pick_up)."""
        body = sdp([AUDIO], self.rtp.getsockname()[1])
        self.send(self.head("INVITE", 1) + "Content-Type: application/sdp\r\n"
                  f"Content-Length: {len(body)}\r\n\r\n{body}")

    def pick_up(self):
        r = self.until(lambda m: (status(m) or 0) >= 200, 5, [])
        if status(r) == 200:
            self.ok = r
            self.ack(r[1]["to"][0], r)
        return status(r)


def up(gw, agent, check, label):
    """A call that the agent has answered: the phone and its stream."""
    p = Phone(gw.target)
    p.dial()
    e = agent.incoming(p.call_id)
    if not check(f"{label}: call.incoming has a stream", e and e["stream"] > 0, e):
        return None, 0
    agent.control(type="call.answer", call_id=p.call_id)
    ok = p.pick_up() == 200 and agent.state(p.call_id, "confirmed")
    check(f"{label}: the call is up", ok)
    return (p if ok else None), e["stream"]


def controls(gw, check):
    agent = Agent(gw)
    e = agent.wait(lambda m: m["type"] == "hello")
    check("controls: hello, protocol 1", e and e["proto"] == 1, e)
    p, stream = up(gw, agent, check, "controls")
    if not p:
        return
    for text in ('{"type":"call.hangup","call_id":null}', '{"type":"call.hangup","call_id":12}',
                 '{"type":"call.hangup","call_id":""}', '{"type":"call.hangup"}',
                 '{"type":"call.hangup","callid":"x"}', '{"type":"call.hangup","call_id":"x',
                 '{"type":"call.hangup","call_id":"x"', "[]", "null",
                 '{"type":"audio.clear"}', '{"type":"audio.mark","call_id":"%s"}' % p.call_id):
        agent.raw(text)
        check(f"controls: {text[:45]}: bad_message", agent.error("bad_message"))
    for code, msg in (("no_such_call", {"type": "call.hangup", "call_id": "another"}),
                      ("no_such_call", {"type": "audio.clear", "call_id": "another"}),
                      ("unknown_type", {"type": "call.transfer", "call_id": p.call_id}),
                      ("wrong_proto", {"type": "hello", "proto": 0})):
        agent.control(**msg)
        check(f"controls: {msg['type']}: {code}", agent.error(code))
    for code, frame in (("bad_audio", struct.pack("<BI", AUDIO_OUT, stream) + b"odd"),
                        ("bad_audio", bytes([AUDIO_OUT, 1])),
                        ("wrong_stream", struct.pack("<BI", AUDIO_OUT, stream + 1) + LOUD),
                        ("wrong_stream", struct.pack("<BI", AUDIO_OUT, 0) + LOUD),
                        ("too_long", bytes(65537)),
                        ("unknown_frame", b"\x11" + LOUD)):
        agent.s.send(frame)
        check(f"controls: a frame of {len(frame)} bytes, type 0x{frame[0]:02x}: {code}",
              agent.error(code))
    for _ in range(50):
        agent.play(0, LOUD)
    check("controls: ...wrong_stream once per stream", not agent.error("wrong_stream", 0.3))
    agent.control(type="call.answer", call_id=p.call_id)
    check("controls: answering again is not an error", agent.wait(
        lambda m: m["type"] == "error" and not m.get("seen"), 0.5) is None)
    check("controls: the call is still up", not agent.state(p.call_id, "disconnected", 0.1))
    agent.control(type="call.hangup", call_id=p.call_id)
    check("controls: a proper call.hangup ends it",
          p.until(lambda m: m[0].startswith("BYE"), 5, []) is not None)


def parties(gw, check):
    agent = Agent(gw)
    for name, text in (("control characters", "\x01" * 200), ("a long name", "\u00eb" * 700),
                       ("backslashes", "\\\\" * 400)):
        p = Phone(gw.target)
        send = p.send
        p.send = lambda t, send=send, text=text: send(
            t.replace("From: <", f'From: "{text}" <').replace("To: <", f'To: "{text}" <'))
        p.dial()
        e = agent.incoming(p.call_id)
        check(f"parties: {name}: one message of at most 2048 bytes",
              e is not None and agent.longest <= 2048, agent.longest)
        check(f"parties: {name}: the caller's address is there", e and "<sip:" in e["from"], e)
        p.cancel()
        agent.state(p.call_id, "disconnected")
        time.sleep(0.2)


def playout(gw, check):
    agent = Agent(gw)
    p = Phone(gw.target)
    p.dial()
    e = agent.incoming(p.call_id)
    if not check("playout: call.incoming", e is not None):
        return
    stream, cid = e["stream"], p.call_id
    # A greeting on the heels of the answer
    agent.control(type="call.answer", call_id=cid)
    for _ in range(40):
        agent.play(stream, LOUD)
    agent.control(type="audio.mark", call_id=cid, name="greeting")
    if not check("playout: the call is up", p.pick_up() == 200):
        return
    m = agent.mark("greeting", 3)
    time.sleep(0.2)
    check("playout: a greeting sent right after call.answer is heard whole",
          m and not m["cleared"] and p.loud >= 19, (m, p.loud))
    # 3 s at once, in pieces that are not 20 ms
    for size in (30, 600, 2000, 63998):
        p.loud, start, pcm = 0, time.monotonic(), LOUD * 150
        for i in range(0, len(pcm), size):
            agent.play(stream, pcm[i:i + size])
        agent.control(type="audio.mark", call_id=cid, name=f"m{size}")
        m = agent.mark(f"m{size}", 5)
        took = time.monotonic() - start
        time.sleep(0.1)
        check(f"playout: 1.5 s sent at once in {size}-byte pieces: heard whole, then marked",
              m and not m["cleared"] and 73 <= p.loud <= 78 and 1.3 < took < 1.9,
              (m, p.loud, round(took, 2)))
    # Barge-in
    agent.play(stream, LOUD * 190)
    agent.play(stream, LOUD * 190)
    agent.control(type="audio.mark", call_id=cid, name="cut")
    time.sleep(0.5)
    t = time.monotonic()
    agent.control(type="audio.clear", call_id=cid)
    m = agent.mark("cut", 1)
    time.sleep(0.5)
    check("playout: audio.clear stops the sound within 0.1 s and returns the mark",
          m and m["cleared"] and p.last - t < 0.1, (m, round(p.last - t, 2)))
    # Hold: the audio waits, in mid-speech, and so does its mark
    for way in ("sendonly", "inactive"):
        p.loud = 0
        agent.play(stream, LOUD * 150)
        agent.control(type="audio.mark", call_id=cid, name=way)
        time.sleep(0.4)
        port = p.rtp.getsockname()[1]
        check(f"playout: {way}: on hold", status(p.reinvite(sdp([AUDIO], port, 2, way))) == 200)
        time.sleep(0.2)
        held = p.loud
        early = agent.mark(way, 1.8)
        check(f"playout: {way}: nothing is played on hold, and the mark waits",
              early is None and p.loud == held, (early, held, p.loud))
        check(f"playout: {way}: resumed", status(p.reinvite(sdp([AUDIO], port, 3))) == 200)
        m = agent.mark(way, 3)
        time.sleep(0.1)
        check(f"playout: {way}: then the rest is heard, and marked",
              m and not m["cleared"] and 70 <= p.loud <= 78, (m, p.loud))
    # More than a minute
    for _ in range(35):
        agent.play(stream, bytes(64000))
    check("playout: over 60 s waiting: audio_full, once",
          agent.error("audio_full") and not agent.error("audio_full", 0.3))
    check("playout: the call ends on its BYE", p.hang_up() == 200)


def streams(gw, check):
    agent = Agent(gw)
    a, old = up(gw, agent, check, "streams: A")
    if not a or not check("streams: A hangs up", a.hang_up() == 200):
        return
    agent.state(a.call_id, "disconnected")
    agent.play(old, LOUD)
    check("streams: audio for a call that has ended: wrong_stream", agent.error("wrong_stream"))
    b, new = up(gw, agent, check, "streams: B")
    if not b:
        return
    check("streams: B has another stream", new != old, (old, new))
    for _ in range(50):
        agent.play(old, LOUD * 2)
    time.sleep(0.5)
    check("streams: B hears nothing meant for A", b.loud == 0, b.loud)
    agent.play(new, LOUD * 20)
    time.sleep(0.5)
    check("streams: B hears what is meant for B", b.loud >= 9, b.loud)
    b.hang_up()


def stall(gw, check):
    agent = Agent(gw)
    a, _ = up(gw, agent, check, "stall: A")
    if not a:
        return
    before = agent.audio
    time.sleep(6)  # reads nothing
    a.hang_up()
    b = Phone(gw.target)
    b.dial()
    time.sleep(0.5)
    check("stall: after 6 s without reading, A's end and B are not lost",
          agent.state(a.call_id, "disconnected") and agent.incoming(b.call_id))
    first = agent.incoming(b.call_id)
    check("stall: audio was dropped instead", agent.audio - before < 150, agent.audio - before)
    try:  # every one of these is answered with an error, which nobody reads
        for _ in range(5000):
            agent.raw("{}")
        cut = False
    except OSError:
        cut = True
    check("stall: a brain that lets events pile up is disconnected",
          cut and gw.wait_log("the brain has missed an event", 2))
    agent.s.close()
    agent = Agent(gw)
    e = agent.incoming(b.call_id)
    check("stall: ...and told of B when it reconnects, with the same stream",
          e and first and e.get("replay") and e["stream"] == first["stream"], (first, e))
    b.cancel()


def log_lines(gw, check):
    agent = Agent(gw)
    odd = " state=disconnected (DISCONNECTED) (id=x) \x1b[31m\x01\u00eb'\""

    def phone(name):
        p = Phone(gw.target)
        p.call_id = name + odd
        send = p.send
        p.send = lambda t: send(t.replace("From: <", 'From: "\x1b[2J name" <'))
        return p

    p = phone("first")
    p.dial()
    e = agent.incoming(p.call_id)
    if not check("log_lines: the brain gets the Call-ID as the caller sent it", e is not None):
        return
    agent.control(type="call.answer", call_id=p.call_id)
    if not check("log_lines: the call is up", p.pick_up() == 200
                 and agent.state(p.call_id, "confirmed")):
        return
    busy = phone("busy")
    busy.dial()
    check("log_lines: a second caller gets 486", busy.pick_up() == 486)
    p.send(p.head("REFER", 2, to=h(p.ok[1], "to"), branch="refer" + p.ftag)
           + "Refer-To: <sip:x@127.0.0.1>\r\nContent-Length: 0\r\n\r\n")
    forged = "[call] forged state=disconnected (DISCONNECTED)"
    body = f"Signal=\x1b\r\nDuration=100\r\n{forged}\r\n"
    p.send(p.head("INFO", 3, to=h(p.ok[1], "to"), branch="info" + p.ftag)
           + f"Content-Type: application/dtmf-relay\r\nContent-Length: {len(body)}\r\n\r\n{body}")
    check("log_lines: a DTMF digit reaches the brain as sent",
          agent.wait(lambda m: m["type"] == "dtmf" and m["digit"] == "\x1b") is not None)
    agent.control(type="call.hangup", call_id="other" + odd)
    check("log_lines: a control for another call is refused", agent.error("no_such_call"))
    agent.s.close()
    check("log_lines: the brain left", gw.wait_log("brain socket closed", 5))
    agent = Agent(gw)
    check("log_lines: the next brain is told the same Call-ID",
          agent.incoming(p.call_id) is not None)
    agent.control(type="call.hangup", call_id=p.call_id)
    check("log_lines: the call ends", agent.state(p.call_id, "disconnected") is not None)
    time.sleep(0.2)
    with open(gw.logpath, "rb") as f:
        whole = [ln.decode("latin-1") for ln in f.read().split(b"\n")]
    bad = [ln for ln in whole if re.search(r"[^\t -~]", ln)]
    check("log_lines: the whole log is printable ASCII, pjsua's part included", not bad, bad[:3])
    check("log_lines: a line in a SIP message is marked as part of it",
          f"| {forged}" in whole and forged not in whole)
    lines = [ln for ln in whole if ln.startswith("[")]  # the gateway's own
    for what, start in (("incoming", r"\[call\] incoming from .* \(id=(first[^ ()]*)\)$"),
                        ("state", r"\[call\] (first[^ ()]*) state=confirmed \(CONFIRMED\)$"),
                        ("end", r"\[call\] (first[^ ()]*) state=disconnected \([A-Z]+\)$"),
                        ("DTMF", r"\[call\] (first[^ ()]*) DTMF '.'$"),
                        ("refusal", r"\[call\] refusing incoming call (busy[^ ()]*) from "),
                        ("transfer", r"\[xfer\] REFER refused 403, Call-ID (first[^ ()]*) \("),
                        ("replay", r"\[gw\] brain connected: .* call (first[^ ()]*) \(state=")):
        n = sum(bool(re.match(start, ln)) for ln in lines)
        check(f"log_lines: one {what} line, with the Call-ID as one word", n == 1, n)


def hosts(gw, check):
    agent = Agent(gw)
    p = Phone(gw.target)
    send = p.send
    p.send = lambda t: send(re.sub(r"(Contact: <sip:caller@)[^>]+", "\\1[evil\x1b[31mTEST]", t))
    p.dial()
    if not check("hosts: the call comes in", agent.incoming(p.call_id) is not None):
        return
    agent.control(type="call.answer", call_id=p.call_id)
    if not check("hosts: the call is up", p.pick_up() == 200
                 and agent.state(p.call_id, "confirmed")):
        return
    agent.control(type="call.hangup", call_id=p.call_id)
    check("hosts: the lookup of the caller's host fails",
          gw.wait_log("could not be resolved", 20))
    with open(gw.logpath, "rb") as f:
        lines = f.read().split(b"\n")
    bad = [ln for ln in lines if re.search(rb"[^\t -~]", ln)]
    check("hosts: the whole log is printable ASCII", not bad, bad[:3])
    check("hosts: the host is in it", any(b"[dns] evil?[31mTEST" in ln for ln in lines))


def hosts_dns(gw, check):
    hosts(gw, check)
    check("hosts_dns: the DNS lookup was tried first", "DNS lookup failed" in gw.text())


def digits(gw, check):
    agent = Agent(gw)
    p = Phone(gw.target)
    body = (sdp([AUDIO], p.rtp.getsockname()[1]).replace("RTP/AVP 0", "RTP/AVP 0 101")
            + "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n")
    p.send(p.head("INVITE", 1) + "Content-Type: application/sdp\r\n"
           f"Content-Length: {len(body)}\r\n\r\n{body}")
    agent.incoming(p.call_id)
    agent.control(type="call.answer", call_id=p.call_id)
    if not check("digits: the call is up", p.pick_up() == 200
                 and agent.state(p.call_id, "confirmed")):
        return
    port = int(re.search(r"m=audio (\d+)", p.ok[2]).group(1))
    seq = 0

    def press(d):
        nonlocal seq
        seq += 1
        p.rtp.sendto(struct.pack("!BBHII", 0x80, 101, seq, seq * 800, 7)
                     + struct.pack("!BBH", d, 10, 160), ("127.0.0.1", port))

    def got():
        agent.wait(lambda m: False, 0.5)
        return "".join(m["digit"] for m in agent.events if m["type"] == "dtmf")

    start = time.monotonic()
    for i in range(1000):
        press(i % 10)
        time.sleep(0.0005)
    d = got()
    most = 41 + 10 * (time.monotonic() - start)
    check("digits: the first 40 arrive, in order", d.startswith("0123456789" * 4), d)
    check("digits: the flood does not", len(d) <= most, (len(d), most))
    time.sleep(0.5)
    press(11)
    check("digits: one after the flood does", got() == d + "#", got())
    agent.control(type="call.hangup", call_id=p.call_id)
    check("digits: the call ends", agent.state(p.call_id, "disconnected") is not None)
    check("digits: the dropped ones are counted",
          gw.wait_log("sent DTMF digits too fast: ", 3))
    n = sum(" DTMF '" in ln for ln in gw.text().splitlines())
    check("digits: one log line for each that arrived", n == len(d) + 1, n)


def failed(gw, check):
    agent = Agent(gw)
    p = Phone(gw.target)
    p.dial()
    agent.incoming(p.call_id)
    agent.control(type="call.answer", call_id=p.call_id)
    check("failed: an answer that fails is reported", agent.error("call_failed"))
    agent.control(type="call.answer", call_id=p.call_id)
    check("failed: the next one works", p.pick_up() == 200
          and agent.state(p.call_id, "confirmed") is not None)
    agent.control(type="call.hangup", call_id=p.call_id)
    check("failed: the call ends", agent.state(p.call_id, "disconnected") is not None)


LEVEL_4 = "log_level = 4\napp_log_level = 4\n"  # whole SIP messages in the log
CONF = {log_lines: LEVEL_4, hosts: "nameserver = none\n", hosts_dns: "nameserver = 127.0.0.1:9\n"}
ROUNDS = (controls, parties, playout, streams, stall, log_lines, hosts, hosts_dns, digits, failed)
ENV = {failed: {"TEAPORT_SIP_TEST_FAIL_CONTROL": "1"}}


def run_round(args, work, check, i, body):
    name = body.__name__
    gw = Gateway(args.binary, work, name, args.port + i, ENV.get(body, {}),
                 conf_extra="aec = false\n" + CONF.get(body, ""))
    try:
        body(gw, check)
        check(f"{name}: the gateway is still up", gw.alive())
    except Exception as e:  # the other rounds go on
        check(f"{name}: no exception", False, repr(e))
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
    work = tempfile.mkdtemp(prefix="agent-")
    check = Checks()
    threads = [threading.Thread(target=run_round, args=(args, work, check, i, r))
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
