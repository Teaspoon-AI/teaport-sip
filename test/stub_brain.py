#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
#
# stub_brain.py — a stand-in for the teaport brain for gateway bring-up tests.
#
# This is the MIT-licensed side of the socket contract (protocol v0). It does
# NOT link PJSIP; it only speaks the framed AF_UNIX SOCK_SEQPACKET protocol.
#
# Modes:
#   --mode echo   (default) : echo every audio.in frame straight back as
#                             audio.out, so the caller hears themselves. This is
#                             the media-loop proof.
#   --mode play   --wav FILE: ignore caller audio; stream FILE (16 kHz mono
#                             S16LE WAV) to the caller on a 20 ms cadence.
#   --mode silent           : consume audio.in, send nothing.
#
# Call control (any mode):
#   --answer                : send call.answer on call.incoming (for a gateway
#                             running auto_answer=false).
#   --hangup-after SECS     : send call.hangup SECS after the call is confirmed
#                             (live or replayed).
#
# It connects to the gateway's listening socket as a client (the gateway is the
# SEQPACKET server). It logs every control message as received (a reconnect
# replay shows up as "replay": true) and the control messages that preceded the
# first audio.in frame, which is how the reconnect test checks that no audio
# reaches a new brain before the replay.
import argparse
import json
import os
import socket
import struct
import sys
import threading
import time
import wave

# Frame type tags (must match src/ipc/protocol.h).
MSG_CONTROL = 0x01
MSG_AUDIO_IN = 0x20   # gateway -> brain
MSG_AUDIO_OUT = 0x21  # brain -> gateway

BYTES_PER_FRAME = 640  # 320 samples * 2 bytes, 16 kHz mono 20 ms
MAX_FRAME = 2048


def log(*a):
    print("[stub_brain]", *a, file=sys.stderr, flush=True)


def send_control(sock, obj):
    payload = json.dumps(obj).encode("utf-8")
    sock.send(bytes([MSG_CONTROL]) + payload)


def send_audio_out(sock, stream, pcm):
    sock.send(struct.pack("<BI", MSG_AUDIO_OUT, stream) + pcm)


def load_wav_frames(path):
    """Return a list of 640-byte S16LE frames from a 16 kHz mono WAV."""
    with wave.open(path, "rb") as w:
        assert w.getnchannels() == 1, "WAV must be mono"
        assert w.getsampwidth() == 2, "WAV must be 16-bit"
        assert w.getframerate() == 16000, "WAV must be 16 kHz"
        raw = w.readframes(w.getnframes())
    frames = []
    for i in range(0, len(raw) - BYTES_PER_FRAME + 1, BYTES_PER_FRAME):
        frames.append(raw[i:i + BYTES_PER_FRAME])
    return frames


class Stats:
    def __init__(self):
        self.audio_in = 0
        self.audio_out = 0
        self.controls = []


def player_thread(sock, stream, frames, stop_evt, stats, loop):
    """Stream WAV frames to the caller at 20 ms cadence."""
    log(f"player: {len(frames)} frames queued (loop={loop})")
    while not stop_evt.is_set():
        for f in frames:
            if stop_evt.is_set():
                break
            try:
                send_audio_out(sock, stream, f)
                stats.audio_out += 1
            except OSError:
                return
            time.sleep(0.02)
        if not loop:
            break
    log("player: done")


def run(args):
    stats = Stats()
    # Wait for the gateway socket to appear.
    deadline = time.time() + args.connect_timeout
    sock = None
    while time.time() < deadline:
        if os.path.exists(args.socket):
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                sock.connect(args.socket)
                break
            except OSError:
                sock = None
                time.sleep(0.2)
        else:
            time.sleep(0.2)
    if sock is None:
        log(f"FATAL: could not connect to {args.socket}")
        return 2
    log(f"connected to {args.socket} (mode={args.mode})")

    # Optional brain hello handshake. The gateway may already have closed the
    # connection (it drops one whose handshake failed); whatever it sent before
    # that is still queued for us, so log the refusal and go on reading.
    try:
        send_control(sock, {"type": "hello", "proto": 1, "role": "brain"})
    except OSError as e:
        log(f"could not send hello ({e}); reading what the gateway sent")

    stop_evt = threading.Event()
    player = None
    call_id = None
    stream = 0
    frames = []
    if args.mode == "play":
        frames = load_wav_frames(args.wav)

    run_deadline = time.time() + args.duration if args.duration else None
    hangup_at = None
    sock.settimeout(0.5)
    try:
        while True:
            if run_deadline and time.time() > run_deadline:
                break
            if hangup_at and time.time() >= hangup_at:
                hangup_at = None
                log("sending call.hangup")
                send_control(sock, {"type": "call.hangup", "call_id": call_id})
            try:
                data = sock.recv(MAX_FRAME)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                log("gateway closed socket")
                break
            tag = data[0]
            payload = data[1:]
            if tag == MSG_CONTROL:
                try:
                    obj = json.loads(payload.decode("utf-8"))
                except Exception:
                    obj = {"raw": payload.decode("utf-8", "replace")}
                stats.controls.append(obj)
                log("control:", obj)
                ctype = obj.get("type")
                if ctype == "call.incoming":
                    call_id = obj.get("call_id")
                    stream = obj.get("stream")
                    if args.answer:
                        log("sending call.answer")
                        send_control(sock, {"type": "call.answer",
                                            "call_id": call_id})
                if (ctype == "call.state" and obj.get("state") == "confirmed"
                        and args.hangup_after is not None):
                    call_id = obj.get("call_id")
                    hangup_at = time.time() + args.hangup_after
                # Start the WAV player once the call is confirmed (media up).
                if (ctype == "call.state" and obj.get("state") == "confirmed"
                        and args.mode == "play" and player is None):
                    player = threading.Thread(
                        target=player_thread,
                        args=(sock, stream, frames, stop_evt, stats, args.loop),
                        daemon=True)
                    player.start()
            elif tag == MSG_AUDIO_IN:
                if stats.audio_in == 0:
                    # (type, state, replay); replay is None for non-call messages,
                    # since hello's own "replay" field advertises the gateway's
                    # support rather than marking a message as replayed.
                    log("first audio_in after controls:",
                        [(c.get("type"), c.get("state"),
                          c.get("replay", False)
                          if str(c.get("type", "")).startswith("call.") else None)
                         for c in stats.controls])
                stats.audio_in += 1
                if args.mode == "echo":
                    try:
                        send_audio_out(sock, stream, payload[4:])
                        stats.audio_out += 1
                    except OSError:
                        break
                # play/silent modes ignore inbound audio
            else:
                log(f"unknown tag 0x{tag:02x}")
    finally:
        stop_evt.set()
        if player:
            player.join(timeout=1.0)
        try:
            sock.close()
        except OSError:
            pass

    log(f"SUMMARY audio_in={stats.audio_in} audio_out={stats.audio_out} "
        f"controls={len(stats.controls)}")
    for c in stats.controls:
        log("  ctl:", c)
    return 0


def main():
    ap = argparse.ArgumentParser(description="teaport brain stub")
    ap.add_argument("--socket", default="/tmp/teaport-sip.sock")
    ap.add_argument("--mode", choices=["echo", "play", "silent"],
                    default="echo")
    ap.add_argument("--wav", help="16 kHz mono S16LE WAV for --mode play")
    ap.add_argument("--loop", action="store_true",
                    help="loop the WAV in play mode")
    ap.add_argument("--duration", type=float, default=0,
                    help="exit after N seconds (0 = run until socket closes)")
    ap.add_argument("--connect-timeout", type=float, default=15.0)
    ap.add_argument("--answer", action="store_true",
                    help="send call.answer on call.incoming")
    ap.add_argument("--hangup-after", type=float, default=None,
                    help="send call.hangup N seconds after the call is confirmed")
    args = ap.parse_args()
    if args.mode == "play" and not args.wav:
        ap.error("--mode play requires --wav")
    sys.exit(run(args))


if __name__ == "__main__":
    main()
