#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""INVITEs during shutdown: SIGTERM a gateway while calls keep arriving.

Each round starts a gateway (no registration, a private socket, a throwaway SIP port on
127.0.0.1), floods it with INVITEs from several UDP sockets -- every answered call is
ACKed and hung up at once, so pjsua's call slots keep turning over and the SIP worker
keeps running onIncomingCall -- and sends SIGTERM at a random moment while the flood
goes on. The flood only stops once the gateway has exited.

Before the fix, ~TeaportAccount walked TeaportAccount::calls_ on the main thread while
an INVITE landing in that window reaped and push_back()ed the same vector on the SIP
worker. Under AddressSanitizer that is a heap-use-after-free report; in a release build
it is a crash or a silent corruption at shutdown.

Then the stall rounds (--stalls), which the flood cannot cover: the gateway's test
hooks hold the SIP worker inside onIncomingCall for a fixed time (pjsua's lock held),
the SIGTERM lands during that stall, and then hold the call's first state callback
open while ~TeaportAccount runs. That is the call a destructor must not delete under
a callback: it has to take the account out of pjsua first (shutdown(), which waits
out onIncomingCall) and hang the call up (which waits out onCallState). The 4 s round
fails without the hangup, the 10 s round without shutdown().

A round passes when the gateway exits 0 on its own within --exit-timeout seconds (plus
the stall), with no sanitizer report. Across the flood, at least one INVITE must have
been refused with 503 by a gateway that was shutting down, and at least one round must
have had calls set up before the SIGTERM (or the run proved nothing).

  python3 test/shutdown_invites.py [-b build/teaport-sip] [-n ROUNDS] [-p PORT] [--stalls MS,...]

Never touches :5060 or a live config: it writes its own conf, and refuses to run if
anything listens on UDP :5060 or on its own port. Stdlib only.
"""
import argparse
import os
import random
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

LIVE_PORT = 5060


def udp_port_bound(port):
    """True if anything has UDP `port` bound (IPv4 or IPv6), from /proc."""
    for f in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(f) as fh:
                next(fh)
                for line in fh:
                    local = line.split()[1]
                    if int(local.rsplit(":", 1)[1], 16) == port:
                        return True
        except OSError:
            continue
    return False


def rand_token(n=10):
    return "%0*x" % (n, random.getrandbits(4 * n))


def parse(data):
    text = data.decode("utf-8", "replace")
    head = text.partition("\r\n\r\n")[0]
    lines = head.split("\r\n")
    hdrs = {}
    compact = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact"}
    for ln in lines[1:]:
        k, sep, v = ln.partition(":")
        if not sep:
            continue
        k = k.strip().lower()
        hdrs.setdefault(compact.get(k, k), []).append(v.strip())
    return lines[0], hdrs


def h(hdrs, name):
    v = hdrs.get(name)
    return v[0] if v else ""


class Flooder(threading.Thread):
    """One UAC socket keeping `slots` calls in flight. A free slot sends a new INVITE
    at once; an answered call is ACKed and hung up after a random `hold` (s); a refused
    one frees its slot after a `backoff` pause. Final responses are counted by status
    code. A refusal is 503 from a stopping gateway, or 486: the gateway's own (one call
    at a time, every INVITE that lands while another call is up), or
    pjsua's when its call slots are full. Since the gateway turns concurrent calls away
    itself, far fewer of the flood's calls are answered before the SIGTERM than when it
    accepted them all; one answered call per round is what the harness needs.

    The pacing is deliberate. Every INVITE pjsua accepts opens an RTP and an RTCP
    socket before the application sees the call, and pjlib returns their ioqueue keys
    only ~500 ms after they close: more than ~50 new calls a second, or 32 at once,
    exhausts its 64 keys and aborts the gateway in pj_ioqueue_register_sock2 -- a
    different failure from the one this harness is after."""

    def __init__(self, target, slots, hold, backoff, stats, lock, once=False):
        super().__init__(daemon=True)
        self.target, self.slots, self.hold, self.backoff = target, slots, hold, backoff
        self.once = once    # one INVITE per slot, never a new one (the stall rounds)
        self.stats, self.lock = stats, lock
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.rtp_port = 40000 + self.port % 20000
        self.stop = threading.Event()
        self.calls = {}     # call-id -> {"state", "due", "msg", "t"}
        self.free_at = []   # times at which a slot becomes free again

    def via(self):
        return f"Via: SIP/2.0/UDP 127.0.0.1:{self.port};branch=z9hG4bK{rand_token()};rport"

    def common(self, call_id, ftag):
        return (f"From: <sip:flood@127.0.0.1:{self.port}>;tag={ftag}\r\n"
                f"Call-ID: {call_id}\r\nMax-Forwards: 70\r\n"
                f"Contact: <sip:flood@127.0.0.1:{self.port}>\r\n")

    def send(self, text):
        try:
            self.sock.sendto(text.encode(), self.target)
        except OSError:
            pass

    def count(self, key):
        with self.lock:
            self.stats[key] = self.stats.get(key, 0) + 1

    def invite(self):
        call_id = f"{rand_token(16)}@shutdown-flood"
        ftag = rand_token(8)
        ruri = f"sip:svc@{self.target[0]}:{self.target[1]}"
        sdp = ("v=0\r\n"
               f"o=- {random.randint(1, 1 << 30)} 1 IN IP4 127.0.0.1\r\n"
               "s=flood\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
               f"m=audio {self.rtp_port} RTP/AVP 0\r\n"
               "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
        self.send(f"INVITE {ruri} SIP/2.0\r\n{self.via()}\r\n{self.common(call_id, ftag)}"
                  f"To: <{ruri}>\r\nCSeq: 1 INVITE\r\n"
                  "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS\r\n"
                  "Content-Type: application/sdp\r\n"
                  f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")
        self.calls[call_id] = dict(state="inviting", ftag=ftag, t=time.monotonic())
        self.count("invites")

    def finish(self, call_id, pause=0.0):
        if self.calls.pop(call_id, None) is not None and not self.once:
            self.free_at.append(time.monotonic() + pause)

    def on_message(self, data):
        start, hdrs = parse(data)
        call_id = h(hdrs, "call-id")
        if not call_id:
            return
        if not start.startswith("SIP/2.0"):
            if start.startswith("ACK"):
                return
            # A request from the gateway (its BYE when it hangs up): 200 it.
            lines = ["SIP/2.0 200 OK"] + [f"Via: {v}" for v in hdrs.get("via", [])]
            lines += [f"From: {h(hdrs, 'from')}", f"To: {h(hdrs, 'to')}",
                      f"Call-ID: {call_id}", f"CSeq: {h(hdrs, 'cseq')}",
                      "Content-Length: 0", "", ""]
            self.send("\r\n".join(lines))
            if start.startswith("BYE"):
                # The gateway hung up: hangupAllCalls, or ~Call while ~TeaportAccount
                # is still walking its calls. Call straight back -- that INVITE is the
                # one that lands inside the teardown.
                self.finish(call_id)
            return
        code = int(start.split()[1])
        cseq = h(hdrs, "cseq")
        call = self.calls.get(call_id)
        if "BYE" in cseq:
            if call and call["state"] == "bye-sent" and code >= 200:
                self.finish(call_id, random.uniform(*self.backoff))
            return
        if code < 200 or "INVITE" not in cseq:
            return
        # ACK every final response (a 2xx end to end, a non-2xx hop by hop), also a
        # retransmitted one: the gateway keeps resending until it is ACKed.
        to = h(hdrs, "to")
        ftag = call["ftag"] if call else rand_token(8)
        common = self.common(call_id, ftag)
        mc = re.search(r"<([^>]+)>", h(hdrs, "contact"))
        ruri = f"sip:svc@{self.target[0]}:{self.target[1]}"
        dest = mc.group(1) if (mc and code < 300) else ruri
        via = self.via() if code < 300 else f"Via: {h(hdrs, 'via')}"
        self.send(f"ACK {dest} SIP/2.0\r\n{via}\r\n{common}To: {to}\r\n"
                  "CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n")
        if not call or call["state"] != "inviting":
            return  # a retransmission
        self.count(code)
        if code < 300:
            call.update(state="up", due=time.monotonic() + random.uniform(*self.hold),
                        bye=(f"BYE {dest} SIP/2.0\r\n{self.via()}\r\n{common}To: {to}\r\n"
                             "CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"))
        else:
            self.finish(call_id, random.uniform(*self.backoff))

    def run(self):
        self.free_at = [time.monotonic() + random.uniform(0, 0.05) for _ in range(self.slots)]
        while not self.stop.is_set():
            now = time.monotonic()
            for t in [t for t in self.free_at if t <= now]:
                self.free_at.remove(t)
                self.invite()
            for call_id, c in list(self.calls.items()):
                if c["state"] == "up" and now >= c["due"]:
                    self.send(c["bye"])
                    c.update(state="bye-sent", t=now)
                elif now - c["t"] > 3.0:
                    # Nothing heard for 3 s (a stopping gateway, a lost reply): move on.
                    self.finish(call_id)
            r, _, _ = select.select([self.sock], [], [], 0.005)
            if r:
                try:
                    data, _ = self.sock.recvfrom(65535)
                except OSError:
                    continue
                self.on_message(data)
        self.sock.close()

def run_round(n, args, binary, workroot, stall_ms=0):
    """One round. With `stall_ms`, a stall round instead of a flood: the gateway's
    TEAPORT_SIP_TEST_INCOMING_DELAY_MS hook holds the SIP worker inside onIncomingCall
    (pjsua's lock held) for that long, one INVITE arrives, and the SIGTERM lands
    `--stall-term` s into the stall. Shutdown then overlaps a call whose callbacks are
    still running, deterministically instead of by chance."""
    work = os.path.join(workroot, f"{'stall' if stall_ms else 'round'}{n:03d}")
    os.makedirs(work)
    sock = os.path.join(work, "gw.sock")
    conf = os.path.join(work, "gw.conf")
    with open(conf, "w") as f:
        f.write(f"bind_addr = 127.0.0.1\nsip_port = {args.port}\nid_uri = sip:svc@127.0.0.1\n"
                f"register = false\nuds_path = {sock}\nauto_answer = true\n"
                f"log_level = 3\napp_log_level = 3\naec = {args.aec}\naec_tail_ms = 256\n")
    # A sanitizer build reports into the round's directory (checked below); options
    # from the environment are kept, with the log path added.
    env = dict(os.environ)
    if stall_ms:
        env["TEAPORT_SIP_TEST_INCOMING_DELAY_MS"] = str(stall_ms)
        if args.state_delay:
            env["TEAPORT_SIP_TEST_STATE_DELAY_MS"] = str(args.state_delay)
    for var, dflt, tag in (("ASAN_OPTIONS", "halt_on_error=1:detect_leaks=0", "asan"),
                           ("TSAN_OPTIONS", "halt_on_error=1", "tsan")):
        opts = env.get(var, dflt)
        if "log_path=" not in opts:
            opts += ":log_path=" + os.path.join(work, tag)
        env[var] = opts
    log = open(os.path.join(work, "gateway.log"), "w")
    proc = subprocess.Popen([binary, conf], stdout=log, stderr=subprocess.STDOUT, env=env)
    deadline = time.monotonic() + 10
    while not os.path.exists(sock) and time.monotonic() < deadline and proc.poll() is None:
        time.sleep(0.02)

    stats, lock = {}, threading.Lock()
    flooders = [Flooder(("127.0.0.1", args.port), 1 if stall_ms else args.slots,
                        (args.min_hold, args.max_hold), (args.min_backoff, args.max_backoff),
                        stats, lock, once=bool(stall_ms))
                for _ in range(1 if stall_ms else args.sockets)]
    result = dict(round=n, work=work)
    if not os.path.exists(sock):
        proc.kill()
        proc.wait()
        log.close()
        result.update(ok=False, why="gateway never opened its socket")
        return result
    for fl in flooders:
        fl.start()
    stalled = False
    if stall_ms:
        # The hook's sleep starts right after this line is logged.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and proc.poll() is None:
            with open(os.path.join(work, "gateway.log"), errors="replace") as fh:
                if "[call] incoming from" in fh.read():
                    stalled = True
                    break
            time.sleep(0.02)
        time.sleep(args.stall_term)
    else:
        time.sleep(random.uniform(args.min_term, args.max_term))
    with lock:
        before = dict(stats)
    t_term = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    exit_timeout = args.exit_timeout + stall_ms / 1000.0
    try:
        rc = proc.wait(timeout=exit_timeout)
        state = "exited"
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait()
        state = "HUNG"
    exit_s = time.monotonic() - t_term
    for fl in flooders:
        fl.stop.set()
    for fl in flooders:
        fl.join(timeout=2)
    log.close()

    san = [f for f in os.listdir(work) if f.startswith(("asan", "tsan"))]
    kind = ""
    if san:
        with open(os.path.join(work, san[0]), errors="replace") as fh:
            m = re.search(r"(AddressSanitizer|ThreadSanitizer): [\w-]+( on [\w ]+)?", fh.read())
            kind = m.group(0) if m else san[0]
    text = open(os.path.join(work, "gateway.log"), errors="replace").read()
    refused = len(re.findall(r"\[call\] refusing incoming call .*shutting down", text))
    answered_before = before.get(200, 0)
    ok = state == "exited" and rc == 0 and not san
    why = []
    if state != "exited":
        why.append(f"no exit {exit_timeout:.0f} s after SIGTERM")
    elif rc != 0:
        why.append(f"exit {rc}" + (f" ({signal.Signals(-rc).name})" if rc < 0 else ""))
    if kind:
        why.append(kind)
    if stall_ms and not stalled:
        ok = False
        why.append("the INVITE never reached onIncomingCall before the SIGTERM")
    result.update(ok=ok, why="; ".join(why), rc=rc, exit_s=exit_s, stats=stats,
                  stall_ms=stall_ms,
                  timeouts=len(re.findall(r"Timed-out trying to acquire", text)),
                  answered_before=answered_before, refused=refused,
                  got503=stats.get(503, 0))
    return result


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-b", "--bin", default=os.path.join(here, "..", "build", "teaport-sip"))
    ap.add_argument("-n", "--rounds", type=int, default=30)
    ap.add_argument("-p", "--port", type=int, default=5076, help="gateway SIP port (not 5060)")
    # Six calls in flight, each held 0.15-0.45 s: ~20 new calls a second, well inside
    # pjlib's ioqueue budget (see Flooder), and the gateway's BYEs at shutdown are
    # answered with new INVITEs at once, while ~TeaportAccount is still running.
    ap.add_argument("--sockets", type=int, default=3, help="flooding UAC sockets")
    ap.add_argument("--slots", type=int, default=2, help="calls in flight per socket")
    ap.add_argument("--min-hold", type=float, default=0.15,
                    help="seconds an answered call is held before the BYE")
    ap.add_argument("--max-hold", type=float, default=0.45)
    ap.add_argument("--min-backoff", type=float, default=0.25,
                    help="seconds a refused INVITE's slot waits before the next one")
    ap.add_argument("--max-backoff", type=float, default=0.4)
    ap.add_argument("--min-term", type=float, default=0.4,
                    help="earliest SIGTERM, seconds into the flood")
    ap.add_argument("--max-term", type=float, default=1.2)
    ap.add_argument("--exit-timeout", type=float, default=15.0,
                    help="seconds a gateway may take to exit after SIGTERM (plus any stall)")
    # The stall rounds (after the flood): see run_round. 4 s outlasts pjsua's 2 s
    # PJSUA_ACQUIRE_CALL_TIMEOUT, so hangupAllCalls() gives up on the stalled call and
    # ~TeaportAccount meets it still in its callbacks. 10 s also outlasts every wait
    # main runs into on the way to freeing the call when the account is NOT taken out
    # of pjsua first (hangupAllCalls 2 s, the hook's 1 s, the destructor's hangup 2 s,
    # ~Call's own hangup 2 s), so that destructor would free it while onIncomingCall
    # is still asleep in the hook.
    ap.add_argument("--stalls", default="4000,10000",
                    help="comma-separated onIncomingCall stalls, ms ('' for none)")
    ap.add_argument("--stall-term", type=float, default=0.5,
                    help="seconds into the stall the SIGTERM lands")
    # Once the stall ends, pjsua reports the call's first state from the same SIP
    # worker, holding the call's dialog lock but not its own: this holds that callback
    # open for 1 s, so ~TeaportAccount always meets the call mid-callback instead of
    # only when the timing happens to line up. Under pjsua's 2 s lock time-out, so a
    # destructor that waits for the call (its hangup) gets it.
    ap.add_argument("--state-delay", type=int, default=1000,
                    help="TEAPORT_SIP_TEST_STATE_DELAY_MS for the stall rounds (0: off)")
    ap.add_argument("--aec", choices=["true", "false"], default="true")
    ap.add_argument("--keep-going", action="store_true",
                    help="run every round even after a failure (to measure a failure rate)")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    ap.add_argument("--seed", type=int)
    args = ap.parse_args()
    if args.seed is not None:
        random.seed(args.seed)

    if args.port == LIVE_PORT:
        sys.exit("refusing port 5060: that is the live line's port")
    if udp_port_bound(LIVE_PORT):
        sys.exit("refusing to run: something listens on UDP :5060 here (a live gateway?)")
    if udp_port_bound(args.port):
        sys.exit(f"UDP {args.port} is in use")
    binary = os.path.abspath(args.bin)
    if not os.access(binary, os.X_OK):
        sys.exit(f"no gateway binary at {binary}")
    workroot = tempfile.mkdtemp(prefix="tsip-shutdown-")

    stalls = [int(x) for x in args.stalls.split(",") if x.strip()]
    t0 = time.monotonic()
    failures, results, stall_results = 0, [], []
    jobs = [(n, 0) for n in range(1, args.rounds + 1)] + \
           [(n, ms) for n, ms in enumerate(stalls, 1)]
    for n, stall_ms in jobs:
        r = run_round(n, args, binary, workroot, stall_ms)
        (stall_results if stall_ms else results).append(r)
        st = r.get("stats", {})
        codes = " ".join(f"{k}={v}" for k, v in sorted(st.items(), key=lambda kv: str(kv[0])))
        if stall_ms:
            print(f"{'ok  ' if r['ok'] else 'FAIL'} stall {stall_ms} ms: "
                  f"exit {r.get('rc')} in {r.get('exit_s', 0):.2f} s; "
                  f"pjsua lock time-outs {r.get('timeouts', 0)}; {codes}"
                  + (f"  <- {r['why']}" if r["why"] else ""), flush=True)
        else:
            print(f"{'ok  ' if r['ok'] else 'FAIL'} round {n:3d}: "
                  f"exit {r.get('rc')} in {r.get('exit_s', 0):.2f} s; "
                  f"answered before SIGTERM {r.get('answered_before', 0)}; "
                  f"refused while stopping {r.get('refused', 0)}; {codes}"
                  + (f"  <- {r['why']}" if r["why"] else ""), flush=True)
        if not r["ok"]:
            failures += 1
            with open(os.path.join(r["work"], "gateway.log"), errors="replace") as fh:
                tail = fh.read().splitlines()[-6:]
            for line in tail:
                print(f"       {line}")
            for f in sorted(os.listdir(r["work"])):
                if f.startswith(("asan", "tsan")):
                    with open(os.path.join(r["work"], f), errors="replace") as fh:
                        for line in fh.read().splitlines()[:30]:
                            print(f"       {line}")
            if not args.keep_going:
                break

    ran = len(results)
    exercised = sum(1 for r in results if r.get("answered_before", 0) > 0)
    refused = sum(r.get("refused", 0) for r in results)
    got503 = sum(r.get("got503", 0) for r in results)
    flood_bad = sum(1 for r in results if not r["ok"])
    print(f"{ran - flood_bad}/{ran} flood rounds clean, "
          f"{sum(1 for r in stall_results if r['ok'])}/{len(stall_results)} stall rounds clean, "
          f"in {time.monotonic() - t0:.0f} s; "
          f"{exercised} had calls answered before the SIGTERM; "
          f"{refused} INVITEs refused while stopping ({got503} 503s seen by the UAC)")
    bad = failures > 0
    if not bad and ran and exercised == 0:
        print("FAIL: no round answered a call before the SIGTERM -- the flood never reached "
              "onIncomingCall, so this proved nothing")
        bad = True
    if not bad and ran and (refused == 0 or got503 == 0):
        print("FAIL: no INVITE was refused with 503 during shutdown")
        bad = True
    if bad or args.keep:
        print(f"work dirs kept under {workroot}")
    else:
        shutil.rmtree(workroot, ignore_errors=True)
    print("PASS" if not bad else "FAIL")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
