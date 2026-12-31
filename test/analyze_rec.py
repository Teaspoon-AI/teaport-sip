#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Analyze a recorded WAV to verify the echo loop carried the test tone.
# Prints RMS and the dominant frequency; exits 0 (PASS) if there is real signal
# and, when --expect-freq is given, that frequency dominates the spectrum.
import argparse
import sys
import wave

import numpy as np


def read_wav(path):
    with wave.open(path, "rb") as w:
        rate = w.getframerate()
        ch = w.getnchannels()
        sw = w.getsampwidth()
        raw = w.readframes(w.getnframes())
    assert sw == 2, "expected 16-bit PCM"
    x = np.frombuffer(raw, dtype="<i2").astype(np.float64)
    if ch > 1:
        x = x.reshape(-1, ch).mean(axis=1)
    return rate, x


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("wav")
    ap.add_argument("--expect-freq", type=float, default=None)
    ap.add_argument("--rms-min", type=float, default=200.0,
                    help="min RMS (of int16) to count as real signal")
    ap.add_argument("--freq-tol", type=float, default=30.0)
    args = ap.parse_args()

    rate, x = read_wav(args.wav)
    dur = len(x) / rate if rate else 0
    if len(x) == 0:
        print(f"FAIL: {args.wav} is empty")
        sys.exit(1)

    rms = float(np.sqrt(np.mean(x * x)))
    peak = float(np.max(np.abs(x)))

    # Dominant frequency via FFT on the active region.
    win = x * np.hanning(len(x))
    spec = np.abs(np.fft.rfft(win))
    freqs = np.fft.rfftfreq(len(x), 1.0 / rate)
    # Ignore DC.
    spec[0] = 0.0
    dom_i = int(np.argmax(spec))
    dom_f = float(freqs[dom_i])

    print(f"file        : {args.wav}")
    print(f"rate        : {rate} Hz")
    print(f"duration    : {dur:.2f} s ({len(x)} samples)")
    print(f"RMS         : {rms:.1f}   peak: {peak:.0f}")
    print(f"dominant f  : {dom_f:.1f} Hz")

    ok = True
    if rms < args.rms_min:
        print(f"FAIL: RMS {rms:.1f} < {args.rms_min} (no echo signal)")
        ok = False
    if args.expect_freq is not None:
        if abs(dom_f - args.expect_freq) > args.freq_tol:
            print(f"FAIL: dominant {dom_f:.1f} Hz != expected "
                  f"{args.expect_freq} Hz (+/-{args.freq_tol})")
            ok = False
        else:
            # Energy concentration at the expected bin.
            band = (freqs > args.expect_freq - args.freq_tol) & \
                   (freqs < args.expect_freq + args.freq_tol)
            frac = float(np.sum(spec[band] ** 2) / np.sum(spec ** 2))
            print(f"energy@{args.expect_freq:.0f}Hz : {frac*100:.1f}% of total")

    print("RESULT      :", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
