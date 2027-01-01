#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""INVITE floods are refused, never the end of the gateway.

Every call pjsua sets up opens an RTP and an RTCP socket in pjmedia's I/O queue, which
holds 64 (PJ_IOQUEUE_MAX_HANDLES), and pjlib returns a closed socket's slot only ~500 ms
later (PJ_IOQUEUE_KEY_FREE_DELAY). Before the fix pjsua did that for every INVITE,
including the ones the gateway then refused 486 because a call was in progress, so ~31
refusals in a burst, or more than ~60 short calls a second, used the queue up, and the
next INVITE aborted the gateway: `pj_ioqueue_register_sock2: Assertion
'!pj_list_empty(&ioqueue->free_list)'` (with pjproject's assertions on). A
scanner or a trunk's retry storm is enough. Three rounds, each on a fresh gateway
(127.0.0.1:5093, register = false), each ending with an ordinary call:

  burst-while-ringing   Call A rings (auto_answer = false). --burst INVITEs (200) from
                        --sockets UDP sockets, sent back to back, unpaced. Each must be
                        refused 486, the brain must hear of none of them, A must still
                        answer, and then the next call must ring and be answerable by the
                        brain's call.answer. On main the gateway aborts after ~31.
  cancel-churn          The line idle, --duration s (5) of INVITEs from --sockets
                        sockets, --inflight (4) at a time each, and every one that rings
                        is CANCELed at once, so the line is idle again within
                        milliseconds and the next INVITE is set up. Every INVITE must end
                        486, 487 or 503, at least one 503 (the gateway's cap on new
                        calls a second was reached: otherwise this proved nothing), no
                        more calls set up than the cap allows, and the brain must hear of
                        no refused caller. Then an ordinary call, as above.
  answer-churn          The same with auto_answer = true: every call that is set up is
                        answered (200, media up), ACKed and BYEd at once.
  retrans-idle          A rings, X is refused 486, A ends, and X's INVITE comes again (a
                        retransmission: X never saw its 486). It is the same transaction,
                        so it must get the same 486 with the same To-tag, and nothing else:
                        no 100/180, no call.incoming for the brain. A new INVITE from X
                        (new branch, CSeq 2) must ring: the refusals remembered for
                        retransmissions must not turn a new transaction away.
  retrans-window        Calls set up until the cap refuses Y 503; once the window has slid
                        Y's INVITE comes again, and must get the same 503, not a call.
  cache-keys            The refusals remembered are one transaction's each: an INVITE whose
                        branch differs from a refused one's only after 100 characters, and
                        a refused INVITE's exact bytes from another source port, are new
                        transactions and must ring once the line is idle.

  bad-offers            100 INVITEs whose offer does not parse, names no media or is not
                        SDP: 400 or 415 each, and the next caller rings at once. They used
                        to spend the cap, so that eight of them a second kept everyone out.
  one-source            INVITEs from 127.0.0.2 that pjsua refuses (420), until that address
                        gets 503: a caller from 127.0.0.1 still rings.

Every INVITE without a response is retransmitted (0.5, 1, 2 s, like a UAC's Timer A),
and so are the churns' CANCELs and BYEs, so a datagram lost to a full socket buffer does
not fail a round. Each gateway must stay
up through its flood, log no media setup failure, keep its refusal log lines to a few a
second (with a summary of the rest), and exit 0 on SIGTERM with no sanitizer report.

  python3 test/invite_flood.py [-b build/teaport-sip] [-p PORT] [--burst N]
                               [--duration S] [--sockets N] [--inflight N] [--only ROUND,...]
                               [--keep]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import os
import random
import re
import select
import shutil
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Brain, Checks, Gateway, answer, final  # noqa: E402
from ring_before_answer import Uac, h, parse, rand_token, status  # noqa: E402

# The gateway's cap on new calls (pjsua call setups) per window, as it logs it at
# startup; these are only the fallback for a gateway that does not.
CAP_LINE = re.compile(r"at most (\d+) new calls per (\d+) ms")
DEFAULT_CAP, DEFAULT_WINDOW_MS = 16, 1000
REFUSAL_LINE = "refusing incoming call"
MEDIA_FAILURE = re.compile(r"Error initializing media channel|PJ_ETOOMANY|"
                           r"Unable to create media transport|Assertion")


class Flooder(threading.Thread):
    """One UDP socket of INVITEs. With `burst`, that many back to back at the start, and
    none after; otherwise `inflight` at a time for `duration` seconds, each replaced by
    a new one as soon as it is over. An INVITE that rings is CANCELed at once
    (`on_ring="cancel"`) or left ringing (`"wait"`); one that is answered is ACKed and
    BYEd at once; a refusal is ACKed. Counts every first final response by status code
    in `stats`, and the call-ids by outcome in `ids`."""

    RETRANSMIT = (0.5, 1.0, 2.0)  # seconds after the INVITE, while nothing came back
    GIVE_UP = 5.0                 # seconds without a final response: lost
    GRACE = 8.0                   # seconds to wait for the last finals after sending

    def __init__(self, target, stats, ids, lock, burst=0, duration=0.0, inflight=1,
                 on_ring="cancel"):
        super().__init__(daemon=True)
        self.target, self.stats, self.ids, self.lock = target, stats, ids, lock
        self.burst, self.duration, self.inflight, self.on_ring = (burst, duration,
                                                                  inflight, on_ring)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.ruri = f"sip:svc@{target[0]}:{target[1]}"
        self.calls = {}  # call-id -> dict

    def count(self, key, n=1):
        with self.lock:
            self.stats[key] = self.stats.get(key, 0) + n

    def note(self, outcome, call_id):
        with self.lock:
            self.ids.setdefault(outcome, set()).add(call_id)

    def send(self, text):
        try:
            self.sock.sendto(text.encode(), self.target)
        except OSError:
            pass

    def head(self, method, c, branch, to=None, ruri=None, cseq=1):
        return (f"{method} {ruri or self.ruri} SIP/2.0\r\n"
                f"Via: SIP/2.0/UDP 127.0.0.1:{self.port};branch=z9hG4bK{branch};rport\r\n"
                f"From: <sip:flood@127.0.0.1:{self.port}>;tag={c['ftag']}\r\n"
                f"To: {to or '<' + self.ruri + '>'}\r\n"
                f"Call-ID: {c['id']}\r\nCSeq: {cseq} {method}\r\nMax-Forwards: 70\r\n"
                f"Contact: <sip:flood@127.0.0.1:{self.port}>\r\n")

    def invite(self):
        c = dict(id=f"{rand_token(16)}@invite-flood", ftag=rand_token(8), branch=rand_token(),
                 t=time.monotonic(), tries=0, heard=False, state="inviting")
        sdp = ("v=0\r\n"
               f"o=- {random.randint(1, 1 << 30)} 1 IN IP4 127.0.0.1\r\n"
               "s=flood\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
               f"m=audio {40000 + self.port % 20000} RTP/AVP 0\r\n"
               "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
        c["text"] = (self.head("INVITE", c, c["branch"]) + "Content-Type: application/sdp\r\n"
                     f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")
        self.calls[c["id"]] = c
        self.send(c["text"])
        self.count("invites")

    def on_message(self, data):
        start, hdrs, _ = parse(data)
        c = self.calls.get(h(hdrs, "call-id"))
        if not start.startswith("SIP/2.0"):
            if start.startswith("ACK"):
                return
            # A request from the gateway (its BYE): 200 it.
            lines = ["SIP/2.0 200 OK"] + [f"Via: {v}" for v in hdrs.get("via", [])]
            lines += [f"From: {h(hdrs, 'from')}", f"To: {h(hdrs, 'to')}",
                      f"Call-ID: {h(hdrs, 'call-id')}", f"CSeq: {h(hdrs, 'cseq')}",
                      "Content-Length: 0", "", ""]
            self.send("\r\n".join(lines))
            if c and start.startswith("BYE"):
                self.done(c)
            return
        if not c:
            return
        code, cseq = int(start.split()[1]), h(hdrs, "cseq")
        if "BYE" in cseq:
            if code >= 200:
                self.done(c)
            return
        if "INVITE" not in cseq:
            return  # the 200 for a CANCEL
        c["heard"] = True
        if code < 200:
            if code == 180 and c["state"] == "inviting":
                self.count("rang")
                if self.on_ring == "cancel":
                    self.follow_up(c, "cancelling",
                                   self.head("CANCEL", c, c["branch"]) + "Content-Length: 0\r\n\r\n")
            return
        to = h(hdrs, "to")
        if code < 300:
            m = re.search(r"<([^>]+)>", h(hdrs, "contact"))
            contact = m.group(1) if m else self.ruri
            self.send(self.head("ACK", c, rand_token(), to=to, ruri=contact)
                      + "Content-Length: 0\r\n\r\n")
        else:  # a non-2xx ACK belongs to the INVITE's transaction: its branch and R-URI
            self.send(self.head("ACK", c, c["branch"], to=to) + "Content-Length: 0\r\n\r\n")
        if c["state"] in ("inviting", "cancelling"):
            self.count(code)
            self.note(code, c["id"])
            if code < 300:
                self.follow_up(c, "bye", self.head("BYE", c, rand_token(), to=to, ruri=contact,
                                                   cseq=2) + "Content-Length: 0\r\n\r\n")
                c["t"] = time.monotonic()
            else:
                self.done(c)

    def follow_up(self, c, state, text):
        """Send a CANCEL or a BYE for `c`, retransmitted (as the INVITE is) until its call
        ends: a datagram lost under the flood must not fail the round."""
        c.update(state=state, ftext=text, ft=time.monotonic(), ftries=0)
        self.send(text)

    def done(self, c):
        self.calls.pop(c["id"], None)

    def run(self):
        t0 = time.monotonic()
        for _ in range(self.burst):
            self.invite()
        while True:
            now = time.monotonic()
            sending = not self.burst and now - t0 < self.duration
            if sending:
                while len(self.calls) < self.inflight:
                    self.invite()
            elif not self.calls or now - t0 > self.duration + self.GRACE:
                break
            for c in list(self.calls.values()):
                age = now - c["t"]
                if age > self.GIVE_UP:
                    self.count("lost")
                    self.note("lost", c["id"])
                    self.done(c)
                elif (c["state"] == "inviting" and not c["heard"]
                      and c["tries"] < len(self.RETRANSMIT) and age >= self.RETRANSMIT[c["tries"]]):
                    c["tries"] += 1
                    self.count("retransmits")
                    self.send(c["text"])
                elif (c["state"] in ("cancelling", "bye") and c["ftries"] < len(self.RETRANSMIT)
                      and now - c["ft"] >= self.RETRANSMIT[c["ftries"]]):
                    c["ftries"] += 1
                    self.count("retransmits")
                    self.send(c["ftext"])
            r, _, _ = select.select([self.sock], [], [], 0.005)
            while r:
                try:
                    data = self.sock.recv(65535)
                except OSError:
                    break
                self.on_message(data)
                r, _, _ = select.select([self.sock], [], [], 0)
        for c in list(self.calls.values()):
            self.count("lost")
            self.note("lost", c["id"])
        self.sock.close()


def flood(target, args, **kw):
    stats, ids, lock = {}, {}, threading.Lock()
    burst = kw.pop("burst", 0)
    per = [burst // args.sockets + (1 if i < burst % args.sockets else 0)
           for i in range(args.sockets)]
    fl = [Flooder(target, stats, ids, lock, burst=per[i], **kw) for i in range(args.sockets)]
    t0 = time.monotonic()
    for f in fl:
        f.start()
    for f in fl:
        f.join(timeout=kw.get("duration", 0) + Flooder.GRACE + 10)
    return stats, ids, time.monotonic() - t0


def cap_of(text):
    m = CAP_LINE.search(text)
    return (int(m.group(1)), int(m.group(2))) if m else (DEFAULT_CAP, DEFAULT_WINDOW_MS)


def incoming_ids(brain):
    with brain.cv:
        return {m.get("call_id") for m in brain.msgs if m.get("type") == "call.incoming"}


def next_call(gw, brain, check, label, auto_answer):
    """After the flood, an ordinary call: it rings and the brain answers it (or, with
    auto_answer, the gateway answers it), and the brain hangs it up."""
    # The cap counts the calls set up in the last window: let it drain first.
    time.sleep(cap_of(gw.text())[1] / 1000.0 + 0.3)
    b = Uac(gw.target)
    b.invite()
    seen = []
    want = 200 if auto_answer else 180
    r = b.until(lambda m: status(m) == want or final(m), 5, seen)
    check(f"{label}: then an ordinary call {'is answered' if auto_answer else 'rings'}",
          status(r) == want, [s[0] for s in seen])
    if status(r) != want:
        return
    check(f"{label}: ...and the brain is told of it",
          brain.wait(lambda m: m.get("type") == "call.incoming"
                     and m.get("call_id") == b.call_id, 3) is not None)
    ok = r if auto_answer else answer(brain, b, check, f"{label}: the ordinary call")
    if auto_answer:
        b.ack(h(ok[1], "to"), ok)
    if ok:
        check(f"{label}: ...is confirmed",
              brain.wait(lambda m: m.get("call_id") == b.call_id
                         and m.get("state") == "confirmed", 5) is not None)
        brain.send({"type": "call.hangup", "call_id": b.call_id})
        check(f"{label}: ...and the brain's call.hangup ends it (BYE)",
              b.until(lambda m: m[0].startswith("BYE"), 5, []) is not None)


def log_checks(gw, check, label, seconds):
    text = gw.text()
    bad = MEDIA_FAILURE.search(text)
    check(f"{label}: no media setup failure or assertion in the log", bad is None,
          bad and text[max(0, bad.start() - 200):bad.end() + 200])
    # A few refusal lines a second, and a summary for the rest; not one per INVITE.
    lines = text.count(REFUSAL_LINE)
    check(f"{label}: refusals logged a few a second, not one line each",
          lines <= 8 * (seconds + 3), f"{lines} lines in {seconds:.0f} s")
    return text


def burst_round(args, work, check):
    label = "burst-while-ringing"
    gw = Gateway(args.binary, work, label, args.port, {})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        a = Uac(gw.target)
        seen = []
        a.invite()
        check(f"{label}: A rings", status(a.until(lambda m: status(m) == 180 or final(m),
                                                    5, seen)) == 180, [s[0] for s in seen])
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "early", 3)

        stats, ids, took = flood(gw.target, args, burst=args.burst, on_ring="wait")
        print(f"      {label}: {dict(sorted(stats.items(), key=str))} in {took:.1f} s",
              flush=True)
        check(f"{label}: the gateway survived {args.burst} INVITEs back to back", gw.alive())
        check(f"{label}: every INVITE was refused 486", stats.get(486, 0) == args.burst,
              stats)
        heard = incoming_ids(brain) & set().union(*ids.values()) if ids else set()
        check(f"{label}: the brain heard of none of them", not heard, sorted(heard)[:3])
        check(f"{label}: A is still ringing for the brain",
              "disconnected" not in brain.states(a.call_id), brain.states(a.call_id))
        ok = answer(brain, a, check, f"{label}: A")
        if ok:
            brain.send({"type": "call.hangup", "call_id": a.call_id})
            check(f"{label}: A's hangup reaches its caller (BYE)",
                  a.until(lambda m: m[0].startswith("BYE"), 5, []) is not None)
            brain.wait(lambda m: m.get("call_id") == a.call_id
                       and m.get("state") == "disconnected", 5)
        if gw.alive():
            next_call(gw, brain, check, label, auto_answer=False)
        check(f"{label}: the gateway is still up", gw.alive())
        log_checks(gw, check, label, took)
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def churn_round(args, work, check, label, auto_answer):
    gw = Gateway(args.binary, work, label, args.port, {},
                 conf_extra="auto_answer = true\n" if auto_answer else "")
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        stats, ids, took = flood(gw.target, args, duration=args.duration,
                                 inflight=args.inflight, on_ring="cancel")
        print(f"      {label}: {dict(sorted(stats.items(), key=str))} in {took:.1f} s",
              flush=True)
        check(f"{label}: the gateway survived {args.duration:.0f} s of it", gw.alive())
        allowed = {200, 486, 503} if auto_answer else {486, 487, 503}
        finals = {k: v for k, v in stats.items() if isinstance(k, int)}
        check(f"{label}: every INVITE got a final response", not stats.get("lost"),
              f"{stats.get('lost')} of {stats.get('invites')} lost")
        check(f"{label}: each one {'/'.join(map(str, sorted(allowed)))}",
              set(finals) <= allowed, finals)
        setups = stats.get(200 if auto_answer else "rang", 0)
        check(f"{label}: calls were set up", setups > 0, stats)
        check(f"{label}: the flood reached the gateway's cap (503s), or it proved nothing",
              stats.get(503, 0) > 0, stats)
        cap, window = cap_of(gw.text())
        most = cap * (took / (window / 1000.0) + 2)
        check(f"{label}: no more calls set up than the cap ({cap} per {window} ms) allows",
              setups <= most, f"{setups} set up in {took:.1f} s")
        refused = ids.get(486, set()) | ids.get(503, set())
        heard = incoming_ids(brain) & refused
        check(f"{label}: the brain heard of no refused caller", not heard, sorted(heard)[:3])
        if gw.alive():
            next_call(gw, brain, check, label, auto_answer)
        check(f"{label}: the gateway is still up", gw.alive())
        log_checks(gw, check, label, took)
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def retransmit(uac):
    """The same INVITE again: same branch, Call-ID, tags and CSeq (Uac.invite builds it
    from the dialog's fixed values), as a UAC's Timer A resends it."""
    uac.invite()


def refusal_of(uac, timeout):
    """Everything `uac` gets for `timeout` s; returns (messages, the first final)."""
    seen = []
    uac.until(lambda m: False, timeout, seen)
    fin = next((m for m in seen if final(m)), None)
    return seen, fin


def check_same_refusal(check, label, first, seen, fin):
    codes = [status(m) for m in seen]
    check(f"{label}: the retransmission gets the same refusal, nothing else",
          fin is not None and status(fin) == status(first) and codes == [status(first)],
          [m[0] for m in seen])
    check(f"{label}: ...with the same To-tag",
          fin is not None and h(fin[1], "to") == h(first[1], "to"),
          fin and (h(first[1], "to"), h(fin[1], "to")))


def retrans_idle_round(args, work, check):
    """A refused INVITE retransmitted after the line went idle is the same transaction:
    it must get its 486 again, not be set up as a new call (a phantom the brain hears
    of, and that turns the next caller away)."""
    label = "retrans-idle"
    gw = Gateway(args.binary, work, label, args.port, {})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        a, x = Uac(gw.target), Uac(gw.target)
        a.invite()
        check(f"{label}: A rings", status(a.until(lambda m: status(m) == 180 or final(m),
                                                    5, [])) == 180)
        x.invite()
        _, first = refusal_of(x, 0.5)
        check(f"{label}: X is refused 486 while A rings", status(first) == 486,
              first and first[0])
        retransmit(x)  # while still busy
        seen, fin = refusal_of(x, 0.5)
        if first:
            check_same_refusal(check, f"{label}: busy", first, seen, fin)
        a.cancel()
        a.until(final, 5, [])
        check(f"{label}: A ends (the line is idle)",
              brain.wait(lambda m: m.get("call_id") == a.call_id
                         and m.get("state") == "disconnected", 5) is not None)
        time.sleep(0.2)
        retransmit(x)  # X never saw its 486: Timer A resends the INVITE
        seen, fin = refusal_of(x, 1.0)
        if first:
            check_same_refusal(check, f"{label}: idle", first, seen, fin)
            x.ack(h(first[1], "to"))
        check(f"{label}: the brain heard nothing of X",
              brain.wait(lambda m: m.get("call_id") == x.call_id, 0.5) is None,
              brain.states(x.call_id))
        # A new transaction is a new INVITE, even with X's Call-ID: the cache of refusals
        # must not turn it away.
        sdp = x.sdp(2)
        x.send(x.head("INVITE", 2, branch=rand_token()) + "Content-Type: application/sdp\r\n"
               f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")
        r = x.until(lambda m: status(m) == 180 or (final(m) and h(m[1], "cseq").startswith("2")),
                    5, [])
        check(f"{label}: a new INVITE from X (new branch, CSeq 2) rings", status(r) == 180,
              r and r[0])
        if status(r) == 180:
            brain.send({"type": "call.hangup", "call_id": x.call_id})
            fin = x.until(lambda m: final(m) and h(m[1], "cseq").startswith("2"), 5, [])
            if fin:
                x.send(x.head("ACK", 2, branch=rand_token(), to=h(fin[1], "to"))
                       + "Content-Length: 0\r\n\r\n")
            brain.wait(lambda m: m.get("call_id") == x.call_id
                       and m.get("state") == "disconnected", 5)
        if gw.alive():
            next_call(gw, brain, check, label, auto_answer=False)
        check(f"{label}: the gateway is still up", gw.alive())
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def retrans_window_round(args, work, check):
    """An INVITE refused 503 over the cap, retransmitted after the window has slid, is
    still the same transaction: the same 503, not a call set up."""
    label = "retrans-window"
    gw = Gateway(args.binary, work, label, args.port, {})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        cap, window = cap_of(gw.text())
        setups = 0
        for _ in range(cap + 4):  # ring and CANCEL until the cap turns one away
            u = Uac(gw.target)
            u.invite()
            r = u.until(lambda m: status(m) == 180 or final(m), 3, [])
            if status(r) != 180:
                break
            setups += 1
            u.cancel()
            fin = u.until(final, 3, [])
            if fin:
                u.ack(h(fin[1], "to"))
        y = Uac(gw.target)
        y.invite()
        _, first = refusal_of(y, 0.5)
        check(f"{label}: after {setups} calls set up, Y is refused 503 (the cap)",
              status(first) == 503, first and first[0])
        time.sleep(window / 1000.0 + 0.3)  # the cap has room again
        retransmit(y)
        seen, fin = refusal_of(y, 1.0)
        if first:
            check_same_refusal(check, label, first, seen, fin)
            y.ack(h(first[1], "to"))
        check(f"{label}: the brain heard nothing of Y",
              brain.wait(lambda m: m.get("call_id") == y.call_id, 0.5) is None,
              brain.states(y.call_id))
        if gw.alive():
            next_call(gw, brain, check, label, auto_answer=False)
        check(f"{label}: the gateway is still up", gw.alive())
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def invite_text(uac):
    """The INVITE Uac.invite() sends, as text (to send it from another socket)."""
    sdp = uac.sdp()
    return (uac.head("INVITE", 1) + "Content-Type: application/sdp\r\n"
            f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")


def cache_keys_round(args, work, check):
    """The refusals remembered for retransmissions must never stand for another
    transaction: two INVITEs whose branches share a long prefix are two transactions, and
    so are the same bytes from another source (a spoofer who learned a coming INVITE's
    branch, Call-ID and From-tag, and sent it first while the line was busy)."""
    label = "cache-keys"
    gw = Gateway(args.binary, work, label, args.port, {})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)

    def busy_then_idle(refuse):
        """A rings, `refuse()` happens, A ends."""
        a = Uac(gw.target)
        a.invite()
        a.until(lambda m: status(m) == 180 or final(m), 5, [])
        refuse()
        a.cancel()
        fin = a.until(final, 5, [])
        if fin:
            a.ack(h(fin[1], "to"))
        brain.wait(lambda m: m.get("call_id") == a.call_id
                   and m.get("state") == "disconnected", 5)
        time.sleep(0.2)

    def rings_then_end(u, what):
        r = u.until(lambda m: status(m) == 180 or final(m), 3, [])
        check(f"{label}: {what} rings (a new transaction)", status(r) == 180, r and r[0])
        if status(r) == 180:
            brain.send({"type": "call.hangup", "call_id": u.call_id})
            fin = u.until(final, 5, [])
            if fin:
                u.ack(h(fin[1], "to"))
            brain.wait(lambda m: m.get("call_id") == u.call_id
                       and m.get("state") == "disconnected", 5)
        time.sleep(cap_of(gw.text())[1] / 1000.0 + 0.2)

    try:
        # Branches that differ only after their first 100 characters.
        u = Uac(gw.target)
        u.branch = "b" * 100 + "1"

        def refuse_long():
            u.invite()
            fin = u.until(final, 3, [])
            check(f"{label}: a long-branch INVITE is refused 486 while A rings",
                  status(fin) == 486, fin and fin[0])
            if fin:
                u.ack(h(fin[1], "to"))
        busy_then_idle(refuse_long)
        u.branch = "b" * 100 + "2"  # same Call-ID, From-tag and CSeq: a new transaction
        u.invite()
        rings_then_end(u, "the INVITE with the next long branch")

        # The same bytes from another source port, first, while the line is busy.
        legit = Uac(gw.target)
        text = invite_text(legit)
        spoof = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        spoof.bind(("127.0.0.1", 0))

        def refuse_spoof():
            spoof.sendto(text.encode(), gw.target)
            r, _, _ = select.select([spoof], [], [], 3)
            got = spoof.recv(65535).decode(errors="replace") if r else ""
            check(f"{label}: the spoofed copy is refused 486 while A rings",
                  got.startswith("SIP/2.0 486"), got.split("\r\n", 1)[0])
        busy_then_idle(refuse_spoof)
        spoof.close()
        legit.send(text)  # the real INVITE, from its own source
        rings_then_end(legit, "the real INVITE, after a spoofed copy from another port,")
        check(f"{label}: the gateway is still up", gw.alive())
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def rings_at_once(gw, brain, check, label):
    u = Uac(gw.target)
    u.invite()
    r = u.until(lambda m: status(m) == 180 or final(m), 3, [])
    check(f"{label}: then the next caller rings, at once", status(r) == 180, r and r[0])
    check(f"{label}: the brain hears of that caller only",
          brain.wait(lambda m: m.get("call_id") == u.call_id, 3) is not None
          and incoming_ids(brain) == {u.call_id}, incoming_ids(brain))


def bad_offers_round(gw, brain, check, label):
    ok = Uac(gw.target).sdp()
    kinds = (("application/sdp", "not sdp at all\n", 400),
             ("application/sdp", ok[:ok.index("m=")], 400),
             ("application/sdp", ok.replace("c=IN IP4 127.0.0.1\r\n", ""), 400),
             ("text/plain", "hello", 415))
    wrong, accept = [], True
    for i in range(100):
        ctype, body, want = kinds[i % len(kinds)]
        u = Uac(gw.target)
        u.send(u.head("INVITE", 1) + f"Content-Type: {ctype}\r\n"
               f"Content-Length: {len(body)}\r\n\r\n{body}")
        r = u.until(final, 3, [])
        if status(r) != want:
            wrong.append((i % len(kinds), r and r[0]))
        elif want == 415:
            accept = accept and "application/sdp" in h(r[1], "accept")
        u.sock.close()
    check(f"{label}: every bad offer gets its 400 or 415", not wrong, wrong[:4])
    check(f"{label}: a 415 names application/sdp in Accept", accept)
    rings_at_once(gw, brain, check, label)
    log_checks(gw, check, label, 1)


def one_source_round(gw, brain, check, label):
    codes = []
    for _ in range(cap_of(gw.text())[0] + 4):
        u = Uac(gw.target)
        u.sock.close()
        u.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sock.bind(("127.0.0.2", 0))
        u.port = u.sock.getsockname()[1]
        body = u.sdp()
        u.send(u.head("INVITE", 1) + "Require: nothing-we-know\r\nContent-Type: application/sdp\r\n"
               f"Content-Length: {len(body)}\r\n\r\n{body}")
        codes.append(status(u.until(final, 3, [])))
        u.sock.close()
    check(f"{label}: 127.0.0.2 gets half the cap, then 503",
          codes == [420] * 8 + [503] * (len(codes) - 8), codes)
    rings_at_once(gw, brain, check, label)


def simple_round(args, work, check, label, body):
    gw = Gateway(args.binary, work, label, args.port, {})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        body(gw, brain, check, label)
        check(f"{label}: the gateway is still up", gw.alive())
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5093)
    ap.add_argument("--burst", type=int, default=200,
                    help="INVITEs sent back to back while a call rings")
    ap.add_argument("--duration", type=float, default=5.0, help="seconds of each churn")
    ap.add_argument("--sockets", type=int, default=4, help="flooding UDP sockets")
    ap.add_argument("--inflight", type=int, default=4,
                    help="INVITEs outstanding per socket during a churn")
    ap.add_argument("--only", help="comma-separated round names")
    ap.add_argument("--keep", action="store_true", help="keep the logs of a passing run")
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="invflood-")
    check = Checks()
    rounds = [
        ("burst-while-ringing", lambda: burst_round(args, work, check)),
        ("cancel-churn", lambda: churn_round(args, work, check, "cancel-churn", False)),
        ("answer-churn", lambda: churn_round(args, work, check, "answer-churn", True)),
        ("retrans-idle", lambda: retrans_idle_round(args, work, check)),
        ("retrans-window", lambda: retrans_window_round(args, work, check)),
        ("cache-keys", lambda: cache_keys_round(args, work, check)),
        ("bad-offers", lambda: simple_round(args, work, check, "bad-offers", bad_offers_round)),
        ("one-source", lambda: simple_round(args, work, check, "one-source", one_source_round)),
    ]
    only = set(args.only.split(",")) if args.only else None
    for name, fn in rounds:
        if only and name not in only:
            continue
        print(f"--- {name}", flush=True)
        fn()
    if check.fails:
        for d in sorted(os.listdir(work)):
            for f in sorted(os.listdir(os.path.join(work, d))):
                if f.startswith(("asan", "tsan")):
                    with open(os.path.join(work, d, f), errors="replace") as fh:
                        print(f"==== {d}/{f}\n" + fh.read()[:6000])
            log = os.path.join(work, d, "gateway.log")
            if os.path.exists(log):
                with open(log, errors="replace") as fh:
                    tail = fh.read().splitlines()[-8:]
                print(f"==== {d}/gateway.log (last lines)\n" + "\n".join(tail))
        print(f"RESULT: FAIL ({len(check.fails)})  logs in {work}")
        sys.exit(1)
    if args.keep:
        print(f"logs in {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
