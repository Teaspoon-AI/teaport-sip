# shellcheck shell=bash disable=SC2034
# SPDX-License-Identifier: GPL-2.0-or-later
# Shared by run_direct_call.sh and run_asterisk_call.sh: finds the binaries, starts the
# gateway and the stub brain in a private directory, and cleans up. Sourced, not run.
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GW="${GW:-$REPO/build/teaport-sip}"
PJ_PREFIX="$(pkg-config --variable=prefix libpjproject 2>/dev/null || echo "$HOME/opt/pjproject-2.18")"
PJSUA="${PJSUA:-$PJ_PREFIX/bin/pjsua}"
for f in "$GW" "$PJSUA"; do
  [ -x "$f" ] || { echo "missing executable: $f (set GW or PJSUA)" >&2; exit 2; }
done
python3 -c 'import numpy' 2>/dev/null || { echo "needs python3-numpy" >&2; exit 2; }

OUT="${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/teaport-call.XXXXXX")}"
mkdir -p "$OUT"
SOCK="$OUT/brain.sock"; TONE="$OUT/tone440.wav"; REC="$OUT/recording.wav"
GW_PID=""; BRAIN_PID=""
rm -f "$REC"

cleanup() {
  [ -z "$BRAIN_PID" ] || kill "$BRAIN_PID" 2>/dev/null
  [ -z "$GW_PID" ] || kill "$GW_PID" 2>/dev/null
}
trap cleanup EXIT

start_gateway() {  # $1 = config file
  "$GW" "$1" >"$OUT/gateway.log" 2>&1 & GW_PID=$!
  for _ in $(seq 1 50); do
    grep -qF '[gw] ready.' "$OUT/gateway.log" && return 0
    kill -0 "$GW_PID" 2>/dev/null || break
    sleep 0.1
  done
  echo "the gateway did not start:" >&2; tail -5 "$OUT/gateway.log" >&2; exit 1
}

start_brain() {
  python3 "$REPO/test/stub_brain.py" --socket "$SOCK" --mode echo >"$OUT/brain.log" 2>&1 &
  BRAIN_PID=$!
}

# call_and_record LOCAL_PORT TARGET [PJSUA OPTIONS...]: plays the tone for 6 s and records
# what comes back. G.711 only, so the codec does not depend on pjsua's defaults. Bound to
# 127.0.0.1, so that its SDP names the address it sends from (rtp_source = sdp), which on a
# machine without a network would be the 127.0.1.1 of its host name.
call_and_record() {
  local port="$1" target="$2"; shift 2
  (sleep 9; echo q) | "$PJSUA" --null-audio --clock-rate 16000 --local-port "$port" --no-tcp --bound-addr 127.0.0.1 \
      --dis-codec opus --dis-codec speex/8000 --dis-codec speex/16000 \
      --dis-codec speex/32000 --dis-codec G722 --dis-codec iLBC --dis-codec GSM \
      --play-file "$TONE" --auto-play --rec-file "$REC" --auto-rec \
      --duration 6 --app-log-level 4 "$@" "$target" >"$OUT/pjsua.log" 2>&1
}

# Stops everything; the script's verdict is the recording's plus the gateway's exit status.
finish() {
  local rc=0 gw_rc
  kill "$BRAIN_PID" 2>/dev/null; wait "$BRAIN_PID" 2>/dev/null; BRAIN_PID=""
  kill -TERM "$GW_PID" 2>/dev/null; wait "$GW_PID"; gw_rc=$?; GW_PID=""
  [ "$gw_rc" = 0 ] || { echo "FAIL: the gateway exited $gw_rc"; rc=1; }
  grep -E '\[(reg|call|uds)\]' "$OUT/gateway.log"
  python3 "$REPO/test/analyze_rec.py" "$REC" --expect-freq 440 || rc=1
  echo "logs and recording in $OUT"
  exit "$rc"
}

python3 "$REPO/test/gen_tone.py" "$TONE" --freq 440 --secs 4 >/dev/null || exit 1
