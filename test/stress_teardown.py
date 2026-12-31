#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# stress_teardown.py -- call setup/teardown stress for the gateway.
#
# A minimal SIP UAC over UDP (no dependencies) that places N back-to-back calls
# at a gateway, streams G.711 audio into each one, and hangs it up after a random
# hold, so that the gateway's teardown lands at a random phase of pjmedia's 20 ms
# media clock. That is what the echo canceller's teardown race needs: the AEC is
# destroyed on the call-state thread while the clock thread may be inside
# pjmedia_echo_capture/playback for the same call.
#
# Who hangs up is chosen per call (--hangup caller|gateway|mixed):
#   caller   the UAC sends BYE (the path that used to crash)
#   gateway  the brain asks the gateway to hang up ({"type":"call.hangup"}), so
#            the teardown runs on the gateway's socket thread instead
# The gateway side needs a brain on its socket. Run test/stub_brain.py
# (--mode echo) for --hangup caller, or pass --brain SOCKET and this script
# connects as the brain itself: it echoes caller audio back like stub_brain's
# echo mode and sends call.hangup when a call is due to end on the gateway side.
#
# Exit status: 0 if every call was answered and torn down cleanly, 1 if the
# gateway stopped answering (crashed or wedged) -- the cycle number is printed.
#
#   python3 test/stress_teardown.py --target 127.0.0.1:5070 --cycles 300
import argparse
import json
import math
import random
import re
import select
import socket
import sys
import threading
import time

MSG_CONTROL, MSG_AUDIO_IN, MSG_AUDIO_OUT = 0x01, 0x20, 0x21


def log(*a):
    print("[stress]", *a, file=sys.stderr, flush=True)


# --- G.711 mu-law ------------------------------------------------------------

def _ulaw(sample):
    BIAS, CLIP = 0x84, 32635
    sign = 0x80 if sample < 0 else 0
    if sample < 0:
        sample = -sample
    sample = min(sample, CLIP) + BIAS
    exp = 7
    mask = 0x4000
    while exp > 0 and not (sample & mask):
        exp -= 1
        mask >>= 1
    mant = (sample >> (exp + 3)) & 0x0F
    return (~(sign | (exp << 4) | mant)) & 0xFF


def _ulaw_decode(b):
    b = ~b & 0xFF
    t = (((b & 0x0F) << 3) + 0x84) << ((b & 0x70) >> 4)
    return (0x84 - t) if (b & 0x80) else (t - 0x84)


_ULAW_ABS = [abs(_ulaw_decode(i)) for i in range(256)]
AUDIBLE_PEAK = 256  # the tone we send peaks near 8000; digital silence decodes to 0


def audible(payload):
    """True if a PCMU payload carries signal rather than digital silence. The
    gateway keeps sending silence frames to a call whose tap is not wired, so a
    bare packet count cannot tell a working audio loop from a dead one."""
    return max(_ULAW_ABS[x] for x in payload) >= AUDIBLE_PEAK


def make_payloads(seconds=2.0, rate=8000):
    """20 ms PCMU payloads: a 440 Hz tone with a little noise, so the echo
    canceller has correlated, non-trivial signal on both of its inputs."""
    rnd = random.Random(1)
    n = int(seconds * rate)
    pcm = [int(8000 * math.sin(2 * math.pi * 440 * i / rate) + rnd.gauss(0, 600))
           for i in range(n)]
    ul = bytes(_ulaw(s) for s in pcm)
    return [ul[i:i + 160] for i in range(0, n - 159, 160)]


# --- SIP helpers ---------------------------------------------------------------

def rand_token(n=10):
    return "%0*x" % (n, random.getrandbits(4 * n))


def parse_msg(data):
    text = data.decode("utf-8", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    start = lines[0]
    hdrs = {}
    compact = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact",
               "l": "content-length", "c": "content-type"}
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k = k.strip().lower()
        k = compact.get(k, k)
        hdrs.setdefault(k, []).append(v.strip())
    return start, hdrs, body


def hdr(hdrs, name):
    v = hdrs.get(name)
    return v[0] if v else ""


class Uac:
    def __init__(self, target, local_ip, sip_port, rtp_port):
        self.target = target
        self.local_ip = local_ip
        self.sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sip.bind((local_ip, sip_port))
        self.sip_port = self.sip.getsockname()[1]
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp.bind((local_ip, rtp_port))
        self.rtp_port = self.rtp.getsockname()[1]
        self.payloads = make_payloads()
        self.inbound_bye = threading.Event()
        self.rtp_rx = 0      # audible RTP packets from the gateway, all calls
        self.call_rx = 0     # ... during the current call only
        self.rx_per_call = []

    # -- transport
    def send(self, text):
        self.sip.sendto(text.encode(), self.target)

    def recv(self, timeout):
        r, _, _ = select.select([self.sip], [], [], timeout)
        if not r:
            return None
        data, _ = self.sip.recvfrom(65535)
        return parse_msg(data)

    def via(self, branch):
        return (f"Via: SIP/2.0/UDP {self.local_ip}:{self.sip_port};"
                f"branch=z9hG4bK{branch};rport")

    def answer_request(self, start, hdrs, code=200, reason="OK"):
        """Reply to a request the gateway sent us (BYE, OPTIONS, ...)."""
        lines = [f"SIP/2.0 {code} {reason}"]
        for v in hdrs.get("via", []):
            lines.append(f"Via: {v}")
        lines += [f"From: {hdr(hdrs, 'from')}", f"To: {hdr(hdrs, 'to')}",
                  f"Call-ID: {hdr(hdrs, 'call-id')}", f"CSeq: {hdr(hdrs, 'cseq')}",
                  "Content-Length: 0", "", ""]
        self.send("\r\n".join(lines))

    # -- one call
    def call(self, hold_s, gw_hangup, brain, min_rtp=1):
        """Returns (ok, detail). ok=False with detail 'no-answer' means the
        gateway never answered the INVITE (crashed/wedged); 'no-media' means
        the call was set up and torn down but fewer than `min_rtp` audible RTP
        packets came back from the gateway, i.e. the caller -> tap -> brain ->
        tap -> caller loop never carried our audio (a tap that is not wired, a
        brain that is not echoing, ...)."""
        call_id = f"{rand_token(16)}@stress"
        ftag = rand_token(8)
        tip, tport = self.target
        ruri = f"sip:svc@{tip}:{tport}"
        sdp = ("v=0\r\n"
               f"o=- {random.randint(1, 1 << 30)} 1 IN IP4 {self.local_ip}\r\n"
               "s=stress\r\n"
               f"c=IN IP4 {self.local_ip}\r\n"
               "t=0 0\r\n"
               f"m=audio {self.rtp_port} RTP/AVP 0 101\r\n"
               "a=rtpmap:0 PCMU/8000\r\n"
               "a=rtpmap:101 telephone-event/8000\r\n"
               "a=fmtp:101 0-16\r\n"
               "a=ptime:20\r\n"
               "a=sendrecv\r\n")
        frm = f"<sip:stress@{self.local_ip}:{self.sip_port}>;tag={ftag}"
        to = f"<{ruri}>"
        common = (f"From: {frm}\r\nCall-ID: {call_id}\r\nMax-Forwards: 70\r\n"
                  f"Contact: <sip:stress@{self.local_ip}:{self.sip_port}>\r\n")
        invite = (f"INVITE {ruri} SIP/2.0\r\n{self.via(rand_token())}\r\n{common}"
                  f"To: {to}\r\nCSeq: 1 INVITE\r\n"
                  "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS\r\n"
                  "Content-Type: application/sdp\r\n"
                  f"Content-Length: {len(sdp)}\r\n\r\n{sdp}")
        self.send(invite)

        # Wait for the final response (retransmit the INVITE like a UAC would).
        deadline = time.time() + 6.0
        next_rtx = time.time() + 0.5
        ok200 = None
        while time.time() < deadline:
            m = self.recv(0.1)
            if m is None:
                if time.time() >= next_rtx:
                    self.send(invite)
                    next_rtx = time.time() + 1.0
                continue
            start, hdrs, body = m
            if not start.startswith("SIP/2.0"):
                self.answer_request(start, hdrs)  # stray BYE from a prior call
                continue
            if hdr(hdrs, "call-id") != call_id:
                continue
            code = int(start.split()[1])
            if code < 200:
                continue
            if code >= 300:
                return False, f"rejected {code}"
            ok200 = (hdrs, body)
            break
        if ok200 is None:
            return False, "no-answer"

        hdrs, body = ok200
        to_tag_hdr = hdr(hdrs, "to")
        mc = re.search(r"<([^>]+)>", hdr(hdrs, "contact"))
        contact = mc.group(1) if mc else ruri
        mport = re.search(r"m=audio (\d+)", body)
        mip = re.search(r"c=IN IP4 ([0-9.]+)", body)
        rtp_dst = (mip.group(1) if mip else tip, int(mport.group(1)) if mport else 0)
        ack = (f"ACK {contact} SIP/2.0\r\n{self.via(rand_token())}\r\n{common}"
               f"To: {to_tag_hdr}\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n")
        self.send(ack)

        # Media: stream PCMU for the hold time; count what the gateway sends back.
        # Anything still queued from the previous call is not this call's.
        while select.select([self.rtp], [], [], 0)[0]:
            self.rtp.recvfrom(2048)
        self.call_rx = 0
        stop = threading.Event()
        rtp_thread = threading.Thread(target=self._rtp_loop, args=(rtp_dst, stop),
                                      daemon=True)
        rtp_thread.start()
        t_end = time.time() + hold_s
        gw_sent_bye = False
        if gw_hangup and brain is not None:
            brain.hangup_at = t_end
        while True:
            now = time.time()
            if gw_hangup:
                if now > t_end + 3.0:  # the brain asked; the BYE never came
                    break
                timeout = 0.05
            else:
                if now >= t_end:
                    break
                timeout = min(0.05, t_end - now)
            m = self.recv(timeout)
            if m is None:
                continue
            start, h2, _ = m
            if start.startswith("BYE") and hdr(h2, "call-id") == call_id:
                self.answer_request(start, h2)
                gw_sent_bye = True
                break
            if start.startswith("SIP/2.0 200") and "INVITE" in hdr(h2, "cseq"):
                self.send(ack)  # our ACK was lost; 200 retransmitted
        stop.set()
        rtp_thread.join(timeout=1.0)
        rx = self.call_rx
        self.rx_per_call.append(rx)

        if gw_hangup:
            if not gw_sent_bye:
                return False, "gw-never-hung-up"
            return (True, "gw-bye") if rx >= min_rtp else (False, "no-media")

        bye = (f"BYE {contact} SIP/2.0\r\n{self.via(rand_token())}\r\n{common}"
               f"To: {to_tag_hdr}\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
        self.send(bye)
        deadline = time.time() + 4.0
        next_rtx = time.time() + 0.5
        while time.time() < deadline:
            m = self.recv(0.1)
            if m is None:
                if time.time() >= next_rtx:
                    self.send(bye)
                    next_rtx = time.time() + 1.0
                continue
            start, h2, _ = m
            if start.startswith("SIP/2.0") and "BYE" in hdr(h2, "cseq") \
                    and hdr(h2, "call-id") == call_id:
                if rx < min_rtp:
                    return False, "no-media"
                return True, "bye-" + start.split()[1]
            if not start.startswith("SIP/2.0"):
                self.answer_request(start, h2)
        return False, "bye-unanswered"

    def _rtp_loop(self, dst, stop):
        seq = random.randint(0, 0xFFFF)
        ts = random.randint(0, 0xFFFFFFFF)
        ssrc = random.getrandbits(32)
        i = 0
        t0 = time.time()
        while not stop.is_set():
            pkt = bytes([0x80, 0x00 | (0x80 if i == 0 else 0)]) + \
                seq.to_bytes(2, "big") + ts.to_bytes(4, "big") + \
                ssrc.to_bytes(4, "big") + self.payloads[i % len(self.payloads)]
            if dst[1]:
                self.rtp.sendto(pkt, dst)
            seq = (seq + 1) & 0xFFFF
            ts = (ts + 160) & 0xFFFFFFFF
            i += 1
            # drain inbound RTP without blocking the 20 ms cadence
            while True:
                r, _, _ = select.select([self.rtp], [], [], 0)
                if not r:
                    break
                pkt, src = self.rtp.recvfrom(2048)
                # from this call's media port, carrying signal (12-byte RTP
                # header, no CSRC/extension from pjmedia)
                if src[1] == dst[1] and len(pkt) > 12 and audible(pkt[12:]):
                    self.rtp_rx += 1
                    self.call_rx += 1
            delay = t0 + i * 0.02 - time.time()
            if delay > 0:
                stop.wait(delay)


class Brain(threading.Thread):
    """Minimal brain: echo caller audio back (like stub_brain --mode echo) and
    send call.hangup once `hangup_at` passes."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        deadline = time.time() + 15
        while True:
            try:
                self.sock.connect(path)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        self.sock.send(bytes([MSG_CONTROL]) + json.dumps(
            {"type": "hello", "proto": 1, "role": "brain"}).encode())
        self.hangup_at = None
        self.call_id = ""
        self.alive = True

    def run(self):
        self.sock.settimeout(0.01)
        while self.alive:
            if self.hangup_at is not None and time.time() >= self.hangup_at:
                self.hangup_at = None
                try:
                    self.sock.send(bytes([MSG_CONTROL]) +
                                   json.dumps({"type": "call.hangup",
                                               "call_id": self.call_id}).encode())
                except OSError:
                    return
            try:
                data = self.sock.recv(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data:
                log("brain: gateway closed the socket")
                self.alive = False
                return
            if data[0] == MSG_CONTROL:
                m = json.loads(data[1:])
                if m["type"] == "call.incoming":
                    self.call_id = m["call_id"]
            if data[0] == MSG_AUDIO_IN:
                try:
                    self.sock.send(bytes([MSG_AUDIO_OUT]) + data[1:])
                except OSError:
                    return


def rx_summary(uac):
    rx = sorted(uac.rx_per_call)
    if not rx:
        return {}
    return {"rtp_rx_per_call_min": rx[0], "rtp_rx_per_call_median": rx[len(rx) // 2]}


def main():
    ap = argparse.ArgumentParser(description="gateway call setup/teardown stress")
    ap.add_argument("--target", default="127.0.0.1:5070", help="gateway host:port")
    ap.add_argument("--local-ip", default="127.0.0.1")
    ap.add_argument("--sip-port", type=int, default=0, help="UAC SIP port (0=any)")
    ap.add_argument("--rtp-port", type=int, default=0, help="UAC RTP port (0=any)")
    ap.add_argument("--cycles", type=int, default=100)
    ap.add_argument("--min-hold", type=float, default=0.2, help="seconds")
    ap.add_argument("--max-hold", type=float, default=1.5, help="seconds")
    ap.add_argument("--max-gap", type=float, default=0.1,
                    help="max random pause between calls, seconds")
    ap.add_argument("--hangup", choices=["caller", "gateway", "mixed"],
                    default="caller")
    ap.add_argument("--brain", help="connect to this gateway socket as the brain "
                                    "(required for --hangup gateway/mixed)")
    ap.add_argument("--min-rtp", type=int, default=1,
                    help="fail a call that gets fewer audible RTP packets back "
                         "(0 = no check)")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()
    if args.hangup != "caller" and not args.brain:
        ap.error("--hangup gateway/mixed needs --brain SOCKET")
    if args.seed is not None:
        random.seed(args.seed)

    host, port = args.target.rsplit(":", 1)
    uac = Uac((host, int(port)), args.local_ip, args.sip_port, args.rtp_port)
    brain = None
    if args.brain:
        brain = Brain(args.brain)
        brain.start()

    counts = {}
    t0 = time.time()
    for n in range(1, args.cycles + 1):
        gw = args.hangup == "gateway" or (args.hangup == "mixed" and random.random() < 0.5)
        hold = random.uniform(args.min_hold, args.max_hold)
        ok, detail = uac.call(hold, gw, brain, args.min_rtp)
        counts[detail] = counts.get(detail, 0) + 1
        if not ok:
            log(f"cycle {n}: FAILED ({detail}) after {time.time() - t0:.0f}s")
            log(f"results: {counts}")
            print(json.dumps({"cycles_ok": n - 1, "failed_at": n, "detail": detail,
                              "counts": counts, **rx_summary(uac)}))
            return 1
        if n % 25 == 0:
            log(f"cycle {n}: ok ({counts}), rtp_rx={uac.rtp_rx}")
        time.sleep(random.uniform(0, args.max_gap))
    log(f"all {args.cycles} cycles ok in {time.time() - t0:.0f}s: {counts}, "
        f"rtp_rx={uac.rtp_rx}")
    print(json.dumps({"cycles_ok": args.cycles, "failed_at": None, "counts": counts,
                      **rx_summary(uac)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
