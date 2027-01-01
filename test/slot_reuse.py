#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""A finished call deleted after pjsua has reused its call slot.

pjsua hands out call slots round-robin over max_calls (4 in the gateway), and every INVITE
it sets up takes one. The gateway's INVITE screen refuses a second caller before pjsua
sees the INVITE; this
test puts them back through pjsua with the TEAPORT_SIP_TEST_REFUSE_LATE hook, so that the
refusals still move the round-robin and the backstop refusal in onIncomingCall is what
is tested. pjsua2 never resets pj::Call::id when a call ends, and ~Call clears the user
data of slot `id` and hangs it up if that slot is active. The gateway deletes a finished
call later (the reaper, when the next call is accepted), so by then the slot can belong
to a newer call, which ~Call damages: before the fix that caller got 100 Trying and
nothing else, and stayed the gateway's active call, turning every later caller away.

Each round, on a fresh gateway (127.0.0.1:5098, register = false, auto_answer = false,
TEAPORT_SIP_TEST_REFUSE_LATE=1):

  1. Call A rings (180). In a `cancel` round the brain does not answer it; in a `bye`
     round the brain answers it and it is up.
  2. N more INVITEs, paced (--pace, 150 ms), are each refused with 486.
  3. A's caller ends A: CANCEL (487) or BYE (200); the brain gets A's disconnected.
  4. Call C's INVITE, which makes the gateway reap A. C must ring (180), reach the
     brain, and be answerable (the brain's call.answer gets 200, then confirmed). In a
     `cancel` round the brain then hangs C up; in a `bye` round C's caller BYEs, and that
     must reach the brain as C's disconnected (C's own callbacks still reach it). Then a
     last call D must ring: the line is not wedged.

With 4 slots, N = 3 and N = 7 put C in A's old slot (the case under test); N = 2 does
not (a control). Every N runs in both modes. The rounds read A's and C's slots from pjsua's log (log level 4,
"Answering call <slot>: code=180") and the run fails if no round reused A's slot, so the
test cannot pass by no longer reaching the bug. Each gateway must exit 0 on SIGTERM with
no sanitizer report. On main before the fix (then 32 slots), N = 31 and 63 failed:
C got only 100 (or a release build aborted).

  python3 test/slot_reuse.py [-b build/teaport-sip] [-p PORT] [-n 2,3,7]
                             [--modes cancel,bye] [--pace S]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import os
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Brain, Checks, Gateway, answer, bye, final  # noqa: E402
from ring_before_answer import Uac, h, status  # noqa: E402

ANSWERING = re.compile(r"Answering call (\d+): code=180")


def slot_of(text, call_id):
    """The slot pjsua rang `call_id` from: its first 180 after the gateway logged the
    INVITE (both on the SIP worker, so in that order)."""
    at = text.find(f"(id={call_id})")
    if at < 0:
        return None
    end = text.find("[call] incoming from", at)  # the next call's INVITE
    m = ANSWERING.search(text, at, end if end >= 0 else len(text))
    return int(m.group(1)) if m else None


def ring(uac, seen):
    uac.invite()
    return uac.until(lambda m: status(m) == 180 or final(m), 5, seen)


def one_round(args, work, check, n, mode):
    """Returns (A's slot, C's slot) as pjsua logged them, None where it did not."""
    label = f"{mode} N={n}"
    gw = Gateway(args.binary, work, f"{mode}{n}", args.port,
                 {"TEAPORT_SIP_TEST_REFUSE_LATE": "1"}, log_level=4)
    slots = (None, None)
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return slots
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        a = Uac(gw.target)
        seen = []
        r = ring(a, seen)
        check(f"{label}: A rings", status(r) == 180, [s[0] for s in seen])
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "early", 3)
        oka = None
        if mode == "bye":
            oka = answer(brain, a, check, f"{label}: A")
            check(f"{label}: A is confirmed",
                  brain.wait(lambda m: m.get("call_id") == a.call_id
                             and m.get("state") == "confirmed", 5) is not None)

        refused, other = 0, []
        for _ in range(n):
            u = Uac(gw.target)
            u.invite()
            fin = u.until(final, 5, [])
            if status(fin) == 486:
                refused += 1
            else:
                other.append(fin and fin[0])
            if fin:
                u.ack(h(fin[1], "to"))
            u.sock.close()
            time.sleep(args.pace)
        check(f"{label}: all {n} INVITEs refused 486 while A rings", refused == n,
              f"{refused} refused, others {other[:3]}")
        check(f"{label}: A is still on for the brain",
              "disconnected" not in brain.states(a.call_id), brain.states(a.call_id))

        if mode == "bye":
            r = bye(a, oka) if oka else None
            check(f"{label}: A's BYE: 200", status(r) == 200, r and r[0])
        else:
            a.cancel()
            fin = a.until(final, 5, [])
            check(f"{label}: A's CANCEL: 487", status(fin) == 487, fin and fin[0])
            if fin:
                a.ack(h(fin[1], "to"))
        check(f"{label}: the brain gets A's disconnected",
              brain.wait(lambda m: m.get("call_id") == a.call_id
                         and m.get("state") == "disconnected", 5) is not None)
        time.sleep(0.2)

        # C: its INVITE reaps A. The bug: A's ~Call acted on C's slot.
        c = Uac(gw.target)
        seen = []
        r = ring(c, seen)
        check(f"{label}: C rings (180)", status(r) == 180, [s[0] for s in seen])
        check(f"{label}: the brain is told of C",
              brain.wait(lambda m: m.get("type") == "call.incoming"
                         and m.get("call_id") == c.call_id, 3) is not None)
        okc = answer(brain, c, check, f"{label}: C")
        if okc:
            check(f"{label}: C is confirmed",
                  brain.wait(lambda m: m.get("call_id") == c.call_id
                             and m.get("state") == "confirmed", 5) is not None)
            if mode == "bye":
                r = bye(c, okc)
                check(f"{label}: C's BYE: 200", status(r) == 200, r and r[0])
                check(f"{label}: C's BYE reaches the brain (disconnected)",
                      brain.wait(lambda m: m.get("call_id") == c.call_id
                                 and m.get("state") == "disconnected", 5) is not None)
            else:
                brain.send({"type": "call.hangup", "call_id": c.call_id})
                check(f"{label}: the brain's call.hangup ends C (BYE)",
                      c.until(lambda m: m[0].startswith("BYE"), 5, []) is not None)
                brain.wait(lambda m: m.get("call_id") == c.call_id
                           and m.get("state") == "disconnected", 5)

        # D: the line takes calls again (before the fix, a wedged C turned everyone
        # after it away with 486).
        d = Uac(gw.target)
        seen = []
        r = ring(d, seen)
        check(f"{label}: the next call D rings too", status(r) == 180, [s[0] for s in seen])
        brain.send({"type": "call.hangup", "call_id": d.call_id})
        fin = d.until(final, 5, [])
        if fin:
            d.ack(h(fin[1], "to"))
        check(f"{label}: the gateway is still up", gw.alive())

        text = gw.text()
        slots = (slot_of(text, a.call_id), slot_of(text, c.call_id))
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)
    sa, sc = slots
    print(f"      {label}: A in slot {sa}, C in slot {sc}"
          + (" (C reused A's slot)" if sa is not None and sa == sc else ""), flush=True)
    return slots


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5098)
    ap.add_argument("-n", "--refusals", default="2,3,7",
                    help="comma-separated refusal counts, one round each")
    ap.add_argument("--modes", default="cancel,bye",
                    help="how A ends: cancel (it rings) and/or bye (it was answered)")
    ap.add_argument("--pace", type=float, default=0.15,
                    help="seconds between refused INVITEs (each one refused late costs "
                         "pjsua a call setup, and the gateway caps those: 8 a "
                         "second from one address)")
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="slotreuse-")
    check = Checks()
    modes = args.modes.split(",")
    if any(m not in ("cancel", "bye") for m in modes):
        sys.exit(f"--modes: cancel and/or bye, not {args.modes}")
    for mode in modes:
        reused = []
        for n in [int(x) for x in args.refusals.split(",")]:
            print(f"--- {mode}: {n} refusals", flush=True)
            sa, sc = one_round(args, work, check, n, mode)
            if sa is not None and sa == sc:
                reused.append(n)
        check(f"{mode}: some round put C in A's old slot (the case under test)",
              bool(reused), "no round reused A's slot: the test did not reach the bug")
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
