#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Generate a known test tone WAV (16 kHz mono S16LE).
# Default: 440 Hz sine, 3 s, so the echo is trivially identifiable by frequency.
import argparse
import math
import struct
import wave


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--freq", type=float, default=440.0)
    ap.add_argument("--secs", type=float, default=3.0)
    ap.add_argument("--rate", type=int, default=16000)
    ap.add_argument("--amp", type=float, default=0.35)
    args = ap.parse_args()

    n = int(args.rate * args.secs)
    peak = int(args.amp * 32767)
    with wave.open(args.out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(args.rate)
        frames = bytearray()
        for i in range(n):
            v = int(peak * math.sin(2 * math.pi * args.freq * i / args.rate))
            frames += struct.pack("<h", v)
        w.writeframes(bytes(frames))
    print(f"wrote {args.out}: {args.freq} Hz, {args.secs}s, {args.rate} Hz mono")


if __name__ == "__main__":
    main()
