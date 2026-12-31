#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Brain controls against calls that end and are reaped.

call.answer and call.hangup arrive on the brain-socket thread, which looks up their call
and hands them to the SIP worker to run, while the SIP worker ends calls
(a caller's BYE or CANCEL) and deletes the ones that have ended (the reaper, which runs
when the next INVITE is accepted). The gateway's test hooks hold a control at the point
that matters, so each overlap happens every time rather than once in a million calls:

  1. answer-vs-cancel   TEAPORT_SIP_TEST_CONTROL_DELAY_MS holds a call.answer just after
                        it looked up the ringing call A. Meanwhile A's caller CANCELs and
                        call B's INVITE makes the SIP worker reap A. The held answer must
                        not touch A's memory, and must not answer B.
  2. hangup-vs-bye      The same for a call.hangup of a call that is up, which the caller
                        ends with a BYE; B must not be hung up.
  3. hangup-in-callback TEAPORT_SIP_TEST_DISCONNECT_DELAY_MS: the brain's call.hangup
                        makes pjsua report A's DISCONNECTED synchronously, inside the
                        hangup; the hook holds that callback after A is marked
                        disconnected, and B calls in. Once, the hangup ran on the
                        brain-socket thread and B's INVITE made the SIP worker reap A
                        while its own callback was still running; now both run on the
                        SIP worker, and B's INVITE must wait for the callback.
  4. hangup-vs-shutdown A call.hangup held (as in 2) across a SIGTERM: the account's
                        destructor hangs up and deletes A on the main thread meanwhile.
  5. churn              No hooks: a brain sending call.answer/call.hangup (for the current
                        call, the previous one, or none) every few ms while callers come
                        and go back to back. A regression net for the sanitizer legs.

Each gateway must exit 0 on SIGTERM with no AddressSanitizer/ThreadSanitizer report. On
main before the fix, 1-5 are heap-use-after-free under ASan.

  python3 test/brain_control_race.py [-b build/teaport-sip] [-p PORT] [--churn SECONDS]

Never touches :5060 or a live config: it writes its own conf. Stdlib only.
"""
import argparse
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ring_before_answer import MSG_CONTROL, Uac, h, status, wait_ready  # noqa: E402

HOLD_MS = 1500  # how long a hook holds the brain-socket thread


class Brain:
    """The brain end of the socket. A reader thread keeps it drained (the gateway streams
    audio_in during a call) and records every control message."""

    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.connect(path)
        self.msgs = []
        self.cv = threading.Condition()
        self.closed = False
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        while True:
            try:
                d = self.s.recv(65536)
            except OSError:
                d = b""
            if not d:
                with self.cv:
                    self.closed = True
                    self.cv.notify_all()
                return
            if d[0] == MSG_CONTROL:
                m = json.loads(d[1:])
                with self.cv:
                    self.msgs.append(m)
                    self.cv.notify_all()

    def send(self, obj):
        try:
            self.s.send(bytes([MSG_CONTROL]) + json.dumps(obj).encode())
            return True
        except OSError:  # the gateway is gone; the checks that follow say so
            return False

    def wait(self, pred, timeout):
        """The first message so far that satisfies pred, waiting up to timeout for it."""
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                for m in self.msgs:
                    if pred(m):
                        return m
                left = deadline - time.monotonic()
                if left <= 0 or self.closed:
                    return None
                self.cv.wait(left)

    def states(self, call_id):
        with self.cv:
            return [m["state"] for m in self.msgs
                    if m.get("type") == "call.state" and m.get("call_id") == call_id]

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class Gateway:
    def __init__(self, binary, work, name, port, env_extra, log_level=3, conf_extra=""):
        """`conf_extra`: more `key = value` lines; a key given again overrides the one
        above (the gateway's config keeps the last)."""
        self.dir = os.path.join(work, name)
        os.makedirs(self.dir)
        self.sock = os.path.join(self.dir, "gw.sock")
        self.logpath = os.path.join(self.dir, "gateway.log")
        conf = os.path.join(self.dir, "gw.conf")
        with open(conf, "w") as f:
            f.write(f"bind_addr = 127.0.0.1\nsip_port = {port}\n"
                    f"id_uri = sip:svc@127.0.0.1:{port}\nregister = false\n"
                    f"uds_path = {self.sock}\nauto_answer = false\naec = true\n"
                    f"log_level = {log_level}\napp_log_level = {log_level}\n{conf_extra}")
        env = dict(os.environ)
        env.update(env_extra)
        # A sanitizer build reports into the gateway's directory (checked in stop()).
        for var, dflt, tag in (("ASAN_OPTIONS", "halt_on_error=1:detect_leaks=0", "asan"),
                               ("TSAN_OPTIONS", "halt_on_error=1", "tsan")):
            opts = env.get(var, dflt)
            if "log_path=" not in opts:
                opts += ":log_path=" + os.path.join(self.dir, tag)
            env[var] = opts
        self.log = open(self.logpath, "w")
        self.proc = subprocess.Popen([binary, conf], stdout=self.log,
                                     stderr=subprocess.STDOUT, env=env)
        wait_ready(self.proc, self.logpath)
        self.target = ("127.0.0.1", port)

    def text(self):
        with open(self.logpath, errors="replace") as fh:
            return fh.read()

    def wait_log(self, needle, timeout, count=1):
        """Wait until `needle` has been logged `count` times (or the gateway died)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.text().count(needle) >= count:
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.01)
        return False

    def alive(self):
        return self.proc.poll() is None

    def stop(self, timeout=15):
        """SIGTERM; returns (exit code or None if hung, sanitizer report kind or "")."""
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            rc = None
        self.log.close()
        return rc, self.sanitizer()

    def sanitizer(self):
        for f in sorted(os.listdir(self.dir)):
            if f.startswith(("asan", "tsan")):
                with open(os.path.join(self.dir, f), errors="replace") as fh:
                    m = re.search(r"(AddressSanitizer|ThreadSanitizer): [\w-]+( on [\w ]+)?",
                                  fh.read())
                return m.group(0) if m else f
        return ""


class Checks:
    def __init__(self):
        self.fails = []

    def __call__(self, name, ok, detail=""):
        print(("PASS  " if ok else "FAIL  ") + name
              + (f"  ({detail})" if detail != "" and not ok else ""), flush=True)
        if not ok:
            self.fails.append(name)
        return ok


def final(m):
    return (status(m) or 0) >= 200 and "INVITE" in h(m[1], "cseq")


def ring(uac, seen=None):
    uac.invite()
    return uac.until(lambda m: status(m) == 180, 5, [] if seen is None else seen)


def answer(brain, uac, check, label):
    """Have the brain answer `uac`'s ringing call; ACK the 200. Returns the 200 or None."""
    brain.send({"type": "call.answer", "call_id": uac.call_id})
    ok = uac.until(lambda m: final(m), 5 + HOLD_MS / 1000.0, [])
    check(f"{label}: the brain's call.answer answers it (200)", status(ok) == 200,
          ok and ok[0])
    if status(ok) == 200:
        uac.ack(h(ok[1], "to"), ok)
        return ok
    return None


def bye(uac, ok, cseq=2):
    """The caller hangs up a call that is up; returns the gateway's 200 for the BYE."""
    uac.in_dialog("BYE", cseq, ok)
    return uac.until(lambda m: "BYE" in h(m[1], "cseq") and (status(m) or 0) >= 200, 5, [])


def finish(gw, check, label, expect_hook=None):
    rc, san = gw.stop()
    text = gw.text()
    if expect_hook:
        check(f"{label}: the test hook held the control",
              text.count(expect_hook) >= 1, "no hook line in the log")
    check(f"{label}: no sanitizer report", not san, san)
    check(f"{label}: the gateway exited 0 on SIGTERM", rc == 0, rc)
    return text


def stale_control_round(args, work, check, label, kind):
    """1-2: a control held across the end of its call and the next call's INVITE."""
    gw = Gateway(args.binary, work, label, args.port,
                 {"TEAPORT_SIP_TEST_CONTROL_DELAY_MS": str(HOLD_MS)})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        finish(gw, check, label)
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        a, b = Uac(gw.target), Uac(gw.target)
        check(f"{label}: A rings", ring(a) is not None)
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "early", 3)
        ok = None
        if kind != "answer":
            ok = answer(brain, a, check, f"{label}: A")
            brain.wait(lambda m: m.get("call_id") == a.call_id
                       and m.get("state") == "confirmed", 5)
        holds = gw.text().count("TEST HOOK: holding")
        if kind == "answer":
            brain.send({"type": "call.answer", "call_id": a.call_id})
        else:
            brain.send({"type": "call.hangup", "call_id": a.call_id})
        check(f"{label}: the control is held with A looked up",
              gw.wait_log("TEST HOOK: holding", 5, holds + 1))
        t0 = time.monotonic()
        # A's caller ends A while the control is held...
        if kind == "answer":
            a.cancel()
            fin = a.until(final, 5, [])
            check(f"{label}: A's CANCEL: 487", status(fin) == 487, fin and fin[0])
            if fin:
                a.ack(h(fin[1], "to"))
        else:
            r = bye(a, ok) if ok else None
            check(f"{label}: A's BYE: 200", status(r) == 200, r and r[0])
        check(f"{label}: the brain gets A's disconnected",
              brain.wait(lambda m: m.get("call_id") == a.call_id
                         and m.get("state") == "disconnected", 5) is not None)
        # ...and B's INVITE makes the SIP worker reap it.
        seen = []
        check(f"{label}: B rings (A reaped)", ring(b, seen) is not None, [s[0] for s in seen])
        check(f"{label}: ...all inside the hold", time.monotonic() - t0 < HOLD_MS / 1000.0,
              f"{time.monotonic() - t0:.2f} s")
        # The held control now goes on, against a call that is gone.
        gw.wait_log("goes on", HOLD_MS / 1000.0 + 5, gw.text().count("goes on") + 1)
        time.sleep(0.3)
        check(f"{label}: the gateway survived the stale control", gw.alive())
        stray = b.until(final, 1.0, [])
        check(f"{label}: the stale control did not touch B", stray is None, stray and stray[0])
        check(f"{label}: B is still ringing for the brain",
              "disconnected" not in brain.states(b.call_id), brain.states(b.call_id))
        okb = answer(brain, b, check, f"{label}: B")
        if okb:
            brain.send({"type": "call.hangup", "call_id": b.call_id})
            b.until(lambda m: m[0].startswith("BYE"), 5 + HOLD_MS / 1000.0, [])
    finally:
        brain.close()
        text = finish(gw, check, label, "TEST HOOK: holding")
    check(f"{label}: the stale control was logged as ignored",
          re.search(r"for call \S+, which has ended: ignored|which is not the active call",
                    text) is not None)


def hangup_in_callback_round(args, work, check):
    """3: B's INVITE against A's DISCONNECTED callback inside the brain's hangup."""
    label = "hangup-in-callback"
    gw = Gateway(args.binary, work, label, args.port,
                 {"TEAPORT_SIP_TEST_DISCONNECT_DELAY_MS": str(HOLD_MS)})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        finish(gw, check, label)
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        a, b = Uac(gw.target), Uac(gw.target)
        check(f"{label}: A rings", ring(a) is not None)
        ok = answer(brain, a, check, f"{label}: A")
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "confirmed", 5)
        time.sleep(0.3)  # media up: the tap and the echo canceller exist
        brain.send({"type": "call.hangup", "call_id": a.call_id})
        check(f"{label}: A's DISCONNECTED callback is held",
              gw.wait_log("holding a brain hangup's DISCONNECTED callback", 5))
        seen = []
        check(f"{label}: B rings (A reaped)", ring(b, seen) is not None, [s[0] for s in seen])
        gw.wait_log("DISCONNECTED callback goes on", HOLD_MS / 1000.0 + 5)
        # The brain's hangup, and so its callback, runs on the SIP worker, which
        # handles B's INVITE only once the callback has returned.
        text = gw.text()
        on, b_at = text.find("DISCONNECTED callback goes on"), text.find(f"(id={b.call_id})")
        check(f"{label}: B's INVITE waited for A's callback (both on the SIP worker)",
              0 <= on < b_at, f"callback done at {on}, B at {b_at}")
        got = a.until(lambda m: m[0].startswith("BYE"), 5, []) if ok else None
        check(f"{label}: A's caller gets the BYE", got is not None)
        check(f"{label}: the gateway survived", gw.alive())
        stray = b.until(final, 1.0, [])
        check(f"{label}: B untouched", stray is None, stray and stray[0])
        okb = answer(brain, b, check, f"{label}: B")
        if okb:
            brain.send({"type": "call.hangup", "call_id": b.call_id})
            b.until(lambda m: m[0].startswith("BYE"), 5, [])
    finally:
        brain.close()
        finish(gw, check, label, "holding a brain hangup's DISCONNECTED callback")


def hangup_vs_shutdown_round(args, work, check):
    """4: a held call.hangup across the account's teardown."""
    label = "hangup-vs-shutdown"
    gw = Gateway(args.binary, work, label, args.port,
                 {"TEAPORT_SIP_TEST_CONTROL_DELAY_MS": str(HOLD_MS)})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        finish(gw, check, label)
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    try:
        a = Uac(gw.target)
        check(f"{label}: A rings", ring(a) is not None)
        answer(brain, a, check, f"{label}: A")
        brain.wait(lambda m: m.get("call_id") == a.call_id and m.get("state") == "confirmed", 5)
        holds = gw.text().count("TEST HOOK: holding")
        brain.send({"type": "call.hangup", "call_id": a.call_id})
        check(f"{label}: the hangup is held with A looked up",
              gw.wait_log("TEST HOOK: holding", 5, holds + 1))
        # SIGTERM now: main hangs A up and ~TeaportAccount deletes it inside the hold
        # (hangupAllCalls + 300 ms), then waits for the brain thread in uds_.stop().
        rc, san = gw.stop(timeout=HOLD_MS / 1000.0 + 15)
        text = gw.text()
        check(f"{label}: the account was torn down inside the hold",
              text.find("[gw] shutting down") < text.rfind("goes on")
              or "goes on" not in text, "teardown came after the hold")
        check(f"{label}: no sanitizer report", not san, san)
        check(f"{label}: the gateway exited 0", rc == 0, rc)
    finally:
        brain.close()


class Caller(threading.Thread):
    """Back-to-back calls for the churn round: each one rings, and then the caller CANCELs
    it, or waits for the brain's answer and BYEs it, or the brain hangs it up first."""

    def __init__(self, target, stop, ids, stats, lock):
        super().__init__(daemon=True)
        self.target, self.stop, self.ids = target, stop, ids
        self.stats, self.lock = stats, lock

    def count(self, k):
        with self.lock:
            self.stats[k] = self.stats.get(k, 0) + 1

    def run(self):
        while not self.stop.is_set():
            u = Uac(self.target)
            with self.lock:
                self.ids.append(u.call_id)
                del self.ids[:-3]
            u.invite()
            self.count("invites")
            # Some callers give up within a few ms, before the brain's answer can land;
            # the rest wait for the answer or the brain's hangup.
            wait = random.uniform(0.0, 0.03) if random.random() < 0.3 else 0.4
            deadline = time.monotonic() + wait
            done = False
            while not done and not self.stop.is_set():
                m = u.recv(max(0.0, deadline - time.monotonic()))
                if m is None:  # our turn: give up on a ringing call
                    u.cancel()
                    self.count("cancels")
                    deadline = time.monotonic() + 2
                    fin = u.until(final, 2, [])
                    if fin:
                        u.ack(h(fin[1], "to"), fin if status(fin) == 200 else None)
                        if status(fin) == 200:  # the answer won the race with our CANCEL
                            bye(u, fin)
                    done = True
                elif m[0].startswith("BYE"):  # the brain hung up (recv sent the 200)
                    self.count("gateway_byes")
                    done = True
                elif status(m) == 200 and final(m):
                    u.ack(h(m[1], "to"), m)
                    self.count("answered")
                    time.sleep(random.uniform(0, 0.1))
                    r = bye(u, m)
                    if r is not None and status(r) == 200:
                        self.count("caller_byes")
                    done = True
                elif final(m):
                    u.ack(h(m[1], "to"))
                    self.count(f"final_{status(m)}")
                    done = True
            u.sock.close()


def churn_round(args, work, check):
    """5: no hooks, many overlaps by chance."""
    label = "churn"
    gw = Gateway(args.binary, work, label, args.port, {})
    if not check(f"{label}: gateway up", os.path.exists(gw.sock)):
        finish(gw, check, label)
        return
    brain = Brain(gw.sock)
    brain.wait(lambda m: m.get("type") == "hello", 5)
    stop, ids, stats, lock = threading.Event(), [], {}, threading.Lock()
    caller = Caller(gw.target, stop, ids, stats, lock)
    caller.start()
    sent = 0
    end = time.monotonic() + args.churn
    try:
        while time.monotonic() < end and gw.alive():
            with lock:
                pick = list(ids)
            msg = {"type": random.choice(["call.answer", "call.answer", "call.hangup"])}
            r = random.random()
            if pick and r < 0.6:
                msg["call_id"] = pick[-1]
            elif len(pick) > 1 and r < 0.8:
                msg["call_id"] = pick[-2]
            brain.send(msg)
            sent += 1
            time.sleep(random.uniform(0.001, 0.02))
    finally:
        stop.set()
        caller.join(timeout=5)
        brain.close()
        print(f"      churn: {sent} brain controls, calls {dict(sorted(stats.items()))}",
              flush=True)
        check(f"{label}: the gateway survived the churn", gw.alive())
        check(f"{label}: calls were answered, refused by the brain and cancelled",
              stats.get("answered", 0) > 0 and stats.get("cancels", 0) > 0
              and stats.get("final_603", 0) + stats.get("gateway_byes", 0) > 0, stats)
        finish(gw, check, label)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", "--binary", default="build/teaport-sip")
    ap.add_argument("-p", "--port", type=int, default=5096)
    ap.add_argument("--churn", type=float, default=20.0, help="seconds of churn (0: skip)")
    ap.add_argument("--only", help="comma-separated round names")
    args = ap.parse_args()
    if args.port == 5060:
        sys.exit("refusing port 5060 (the production SIP port)")
    work = tempfile.mkdtemp(prefix="brainrace-")
    check = Checks()
    rounds = [
        ("answer-vs-cancel", lambda: stale_control_round(args, work, check,
                                                         "answer-vs-cancel", "answer")),
        ("hangup-vs-bye", lambda: stale_control_round(args, work, check,
                                                      "hangup-vs-bye", "hangup")),
        ("hangup-in-callback", lambda: hangup_in_callback_round(args, work, check)),
        ("hangup-vs-shutdown", lambda: hangup_vs_shutdown_round(args, work, check)),
        ("churn", lambda: churn_round(args, work, check) if args.churn > 0 else None),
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
        print(f"RESULT: FAIL ({len(check.fails)})  logs in {work}")
        sys.exit(1)
    shutil.rmtree(work, ignore_errors=True)
    print("RESULT: PASS")


if __name__ == "__main__":
    main()
