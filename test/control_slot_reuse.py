#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""A brain control for a call that ends while a newer call takes its slot.

A brain's call.answer / call.hangup checks that its call has not ended, then has pjsua act
on the call's slot (getId()). pjsua hands out call slots round-robin over max_calls (the
gateway's 4), and every INVITE pjsua
sets up takes one. With the TEAPORT_SIP_TEST_REFUSE_LATE hook the gateway refuses a second
caller 486 after pjsua has set it up (otherwise its INVITE screen refuses those
first), so after 3 refusals during a ringing call A the next INVITE gets A's slot as soon
as A ends. If A ends and that INVITE (call C) arrives between the control's check and its
act, the control acts on C: call.answer answers a caller the brain never chose,
call.hangup refuses C with 603. (Without the hook, 3 calls set up and ended after A get
the round-robin there too.)

Each round, on a fresh gateway (127.0.0.1:5097, register = false, auto_answer = false,
pjsua log level 4): A rings, N INVITEs (3) are refused 486, paced, and the brain sends a
control for A. While a test hook holds that control, A's caller CANCELs and C's INVITE
follows at once.

  answer-held, hangup-held
      TEAPORT_SIP_TEST_CONTROL_ACT_DELAY_MS holds the control between its check and the
      act. The CANCEL and C's INVITE must wait for the act: the control acts on A (the
      answer answers A, the hangup refuses A with 603), and only then does the SIP
      worker see the CANCEL and C. Before the fix the control ran on the brain-socket
      thread, the SIP worker handled both inside the hold, C took A's slot, and the
      control answered C (200) or refused it (603).
  answer-handover, hangup-handover
      TEAPORT_SIP_TEST_CONTROL_DELAY_MS holds the control on the brain-socket thread with
      A looked up, before the check. A ends and C takes A's slot inside the hold; then
      the control must find A ended and be ignored.
  answer-then-hangup, hangup-then-answer
      No hooks: two controls for A back to back must act in the order sent (200 then a
      BYE; 603 and the answer ignored).

In every round C must never get a 200 or a 603 that its own control did not ask for, and
must ring and be answerable by its own call.answer, unless A was legitimately answered
first (answer-held after the fix), when C is turned away 486 like any second caller and
a later call D must ring and answer instead. A last call D must ring in every round, and
each gateway must exit 0 on SIGTERM with no sanitizer report. The handover rounds fail if
C did not land in A's slot, so the test cannot pass by missing the case.

  python3 test/control_slot_reuse.py [-b build/teaport-sip] [-p PORT] [-n 3]
                                     [--only ROUND,...] [--pace S]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from brain_control_race import Brain, Checks, Gateway, answer, bye, final  # noqa: E402
from ring_before_answer import Uac, h, status  # noqa: E402
from slot_reuse import slot_of  # noqa: E402

HOLD_MS = 1500


def ring_or_final(m):
    return status(m) == 180 or final(m)


def refuse_n(gw, n, pace):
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
        time.sleep(pace)
    return refused, other


def handled_at(text, call_id):
    """Where the gateway's log first shows it handling `call_id`'s INVITE (accepted or
    refused), or -1."""
    at = [i for i in (text.find(f"(id={call_id})"),
                      text.find(f"refusing incoming call {call_id}")) if i >= 0]
    return min(at) if at else -1


def end_call(brain, uac, label, check):
    """The brain hangs up a call that is up or ringing; the caller sees BYE or 603."""
    brain.send({"type": "call.hangup", "call_id": uac.call_id})
    m = uac.until(lambda m: m[0].startswith("BYE") or final(m), 5, [])
    if m and final(m):
        uac.ack(h(m[1], "to"))
    check(f"{label}: the brain's call.hangup ends it", m is not None)


def last_call(gw, brain, check, label):
    """D: the line still takes a call, and the brain can answer and end it."""
    d = Uac(gw.target)
    seen = []
    d.invite()
    r = d.until(ring_or_final, 5, seen)
    check(f"{label}: the next call D rings", status(r) == 180, [s[0] for s in seen])
    if status(r) == 180:
        okd = answer(brain, d, check, f"{label}: D")
        if okd:
            end_call(brain, d, f"{label}: D", check)


def held_round(args, work, check, label, kind, hook):
    env = {"TEAPORT_SIP_TEST_CONTROL_ACT_DELAY_MS" if hook == "act"
           else "TEAPORT_SIP_TEST_CONTROL_DELAY_MS": str(HOLD_MS),
           "TEAPORT_SIP_TEST_REFUSE_LATE": "1"}
    gw = Gateway(args.binary, work, label, args.port, env, log_level=4)
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    a, c = Uac(gw.target), Uac(gw.target)
    try:
        seen = []
        a.invite()
        check(f"{label}: A rings", status(a.until(ring_or_final, 5, seen)) == 180,
              [s[0] for s in seen])
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "early", 3)
        refused, other = refuse_n(gw, args.refusals, args.pace)
        check(f"{label}: all {args.refusals} INVITEs refused 486 while A rings",
              refused == args.refusals, f"{refused} refused, others {other[:3]}")

        # The brain's control for A, held by the hook...
        holds = gw.text().count("TEST HOOK: holding")
        brain.send({"type": f"call.{kind}", "call_id": a.call_id})
        check(f"{label}: the hook holds the control",
              gw.wait_log("TEST HOOK: holding", 5, holds + 1))
        t0 = time.monotonic()
        # ...while A's caller gives up and C calls in, right behind the CANCEL.
        a.cancel()
        c.invite()
        check(f"{label}: CANCEL and C's INVITE sent inside the hold",
              time.monotonic() - t0 < HOLD_MS / 1000.0, f"{time.monotonic() - t0:.2f} s")

        fin_a = a.until(final, HOLD_MS / 1000.0 + 5, [])
        seen_c = []
        r_c = c.until(ring_or_final, HOLD_MS / 1000.0 + 5, seen_c)
        gw.wait_log("acts now" if hook == "act" else "goes on", HOLD_MS / 1000.0 + 5)
        # Whatever else reaches C before its own control: a 200 or 603 here is the bug.
        stray = c.until(final, 1.0, []) if status(r_c) == 180 else None
        c_msgs = [s[0] for s in seen_c] + ([stray[0]] if stray else [])
        c_codes = [status(s) for s in seen_c] + ([status(stray)] if stray else [])
        check(f"{label}: A's control never answered C", 200 not in c_codes, c_msgs)
        check(f"{label}: A's control never refused C (603)", 603 not in c_codes, c_msgs)
        check(f"{label}: the brain saw no answer of C it did not send",
              not {"connecting", "confirmed"} & set(brain.states(c.call_id)),
              brain.states(c.call_id))

        text = gw.text()
        if hook == "act":
            acted, c_at = text.find("acts now"), handled_at(text, c.call_id)
            check(f"{label}: C's INVITE waited for A's control to act",
                  0 <= acted < c_at, f"act at {acted}, C at {c_at}")

        # A: answered by its control (the CANCEL came too late), refused 603 by it, or
        # ended by the CANCEL (487) when the control found it ended.
        sa = status(fin_a)
        if kind == "answer" and hook == "act":
            check(f"{label}: the control answered A, not C (A: 200)", sa == 200,
                  fin_a and fin_a[0])
        elif kind == "hangup" and hook == "act":
            check(f"{label}: the control refused A, not C (A: 603)", sa == 603,
                  fin_a and fin_a[0])
        else:
            check(f"{label}: A's CANCEL: 487", sa == 487, fin_a and fin_a[0])
            check(f"{label}: the control was logged as ignored",
                  "which has ended: ignored" in text)
        if sa == 200:
            a.ack(h(fin_a[1], "to"), fin_a)
            r = bye(a, fin_a)
            check(f"{label}: A's BYE: 200", status(r) == 200, r and r[0])
        elif fin_a:
            a.ack(h(fin_a[1], "to"))
        check(f"{label}: the brain gets A's disconnected",
              brain.wait(lambda m: m.get("call_id") == a.call_id
                         and m.get("state") == "disconnected", 5) is not None)

        if status(r_c) == 486 and sa == 200:
            # A was answered before C's INVITE was handled: C is a second caller.
            print(f"      {label}: C was refused 486 (A was up when it came in)", flush=True)
        else:
            check(f"{label}: C rings", status(r_c) == 180, c_msgs)
            check(f"{label}: the brain is told of C",
                  brain.wait(lambda m: m.get("type") == "call.incoming"
                             and m.get("call_id") == c.call_id, 3) is not None)
            if status(r_c) == 180 and not stray:
                okc = answer(brain, c, check, f"{label}: C (its own control)")
                if okc:
                    check(f"{label}: C is confirmed",
                          brain.wait(lambda m: m.get("call_id") == c.call_id
                                     and m.get("state") == "confirmed", 5) is not None)
                    end_call(brain, c, f"{label}: C", check)
        last_call(gw, brain, check, label)
        check(f"{label}: the gateway is still up", gw.alive())
        text = gw.text()
        sa_slot, sc_slot = slot_of(text, a.call_id), slot_of(text, c.call_id)
        print(f"      {label}: A in slot {sa_slot}, C in slot {sc_slot}"
              + (" (C reused A's slot)" if sa_slot is not None and sa_slot == sc_slot
                 else ""), flush=True)
        if hook == "handover":
            check(f"{label}: C landed in A's old slot (the case under test)",
                  sa_slot is not None and sa_slot == sc_slot, (sa_slot, sc_slot))
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def order_round(args, work, check, label, first, second):
    """Two controls for A back to back, no hooks: they act in the order sent."""
    gw = Gateway(args.binary, work, label, args.port, {}, log_level=3)
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        gw.stop()
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    a = Uac(gw.target)
    try:
        seen = []
        a.invite()
        check(f"{label}: A rings", status(a.until(ring_or_final, 5, seen)) == 180,
              [s[0] for s in seen])
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "early", 3)
        brain.send({"type": f"call.{first}", "call_id": a.call_id})
        brain.send({"type": f"call.{second}", "call_id": a.call_id})
        fin = a.until(final, 5, [])
        if first == "answer":
            check(f"{label}: the answer acts first (A: 200)", status(fin) == 200,
                  fin and fin[0])
            if status(fin) == 200:
                a.ack(h(fin[1], "to"), fin)
                check(f"{label}: then the hangup (A gets a BYE)",
                      a.until(lambda m: m[0].startswith("BYE"), 5, []) is not None)
        else:
            check(f"{label}: the hangup acts first (A: 603)", status(fin) == 603,
                  fin and fin[0])
            if fin:
                a.ack(h(fin[1], "to"))
            stray = a.until(final, 1.0, [])
            check(f"{label}: the answer that follows is ignored", stray is None,
                  stray and stray[0])
        check(f"{label}: the brain gets A's disconnected",
              brain.wait(lambda m: m.get("call_id") == a.call_id
                         and m.get("state") == "disconnected", 5) is not None)
        # (`confirmed` only if our ACK beat the hangup.)
        states = [s for s in brain.states(a.call_id) if s != "confirmed"]
        check(f"{label}: A's states for the brain",
              states == (["incoming", "early", "connecting", "disconnected"]
                         if first == "answer" else ["incoming", "early", "disconnected"]),
              brain.states(a.call_id))
        last_call(gw, brain, check, label)
    finally:
        brain.close()
        rc, san = gw.stop()
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5097)
    ap.add_argument("-n", "--refusals", type=int, default=3,
                    help="INVITEs refused while A rings (3 puts C in A's slot)")
    ap.add_argument("--pace", type=float, default=0.04,
                    help="seconds between refused INVITEs (see test/slot_reuse.py)")
    ap.add_argument("--only", help="comma-separated round names")
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="ctlslot-")
    check = Checks()
    rounds = [
        ("answer-held", lambda n: held_round(args, work, check, n, "answer", "act")),
        ("hangup-held", lambda n: held_round(args, work, check, n, "hangup", "act")),
        ("answer-handover", lambda n: held_round(args, work, check, n, "answer", "handover")),
        ("hangup-handover", lambda n: held_round(args, work, check, n, "hangup", "handover")),
        ("answer-then-hangup", lambda n: order_round(args, work, check, n, "answer", "hangup")),
        ("hangup-then-answer", lambda n: order_round(args, work, check, n, "hangup", "answer")),
    ]
    only = set(args.only.split(",")) if args.only else None
    for name, fn in rounds:
        if only and name not in only:
            continue
        print(f"--- {name}", flush=True)
        fn(name)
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
