#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Brain (re)connect: the gateway resynchronizes a brain that connects mid-call
# (docs/PROTOCOL.md "Brain (re)connect").
#
#   gateway (auto-answer, register=false, throwaway SIP port + socket) + stub_brain
#   (echo) + a pjsua UAC that plays a tone and records what comes back.
#
#   1. Mid-call restart: the brain is SIGKILLed and a fresh one started. The new
#      brain must get hello + call.incoming + call.state=confirmed (replay:true)
#      before its first audio_in, and the tone must come back again.
#   2. Two quick reconnects: kill, start, kill 0.3 s later, start. The last brain
#      gets a complete replay; the call still ends with a live `disconnected`.
#      In between, a client bursts ~1 s of a 1 kHz tone into the playout queue and
#      reconnects within a millisecond: the gateway must flush that tail when the
#      client goes (the caller never hears it) and replay the call again.
#   3. Reconnect with no call up: hello only, no replay.
#   4. The call ends while no brain is connected (the caller hangs up during the
#      gap): the next brain gets hello only.
#   5. The brain hangs the call up and dies at once, with the caller's UA frozen
#      (SIGSTOP) so the BYE goes unanswered: the next brain gets hello only, because
#      pjsua reports `disconnected` as the hangup is issued, not at the BYE's 200.
#   6. Connect during call setup (auto_answer=false, second gateway run): the
#      gateway answered the INVITE 180 Ringing at once, so a brain that connects
#      while the call still rings is replayed `early`, answers, and gets `confirmed`
#      live (no replay flag); the caller saw the 180 before the 200.
#   7. Deterministic races, a gateway run with the delay hooks (src/test_hooks.h):
#      a. a brain connects between the live call.incoming and pjsua's first
#         call.state, and its handshake holds the record while that state arrives:
#         `incoming` must reach it exactly once, after the replay;
#      c. a client disconnects mid-handshake: the gateway drops it, and the next
#         brain gets the full replay.
#   8. A handshake frame dropped (as ENOBUFS would) with the brain still connected,
#      a gateway run with the fault hook: the gateway must close the connection,
#      not open it half-synchronized, and the next brain must get the full replay.
#
# Safe to run beside a live gateway: its own ports (default 5090/6090, never 5060),
# its own socket under $OUT, register=false, and a generated config that is checked
# before every launch. It never reads a real teaport-sip.conf.
#
# Usage: bash test/run_reconnect.sh     (after building build/teaport-sip)
#   env: GW, PJSUA, PORT, UAC_PORT, OUT
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
GW="${GW:-$REPO/build/teaport-sip}"
# The pjsua sample that scripts/build-pjproject.sh builds: installed as <prefix>/bin/pjsua
# (the prefix pkg-config knows pjproject by, else the script's default), or in its source
# tree (named with the target triplet: pjsua-x86_64-unknown-linux-gnu, say).
_pj_prefix="$(pkg-config --variable=prefix libpjproject 2>/dev/null || true)"
PJSUA="${PJSUA:-$(ls "${_pj_prefix:-/nonexistent}/bin/pjsua" "$HOME/opt/pjproject-2.18/bin/pjsua" \
                     "$HOME"/src/pjproject/pjsip-apps/bin/pjsua-* 2>/dev/null | head -1)}"
PORT="${PORT:-5090}"
UAC_PORT="${UAC_PORT:-6090}"
OUT="${OUT:-$(mktemp -d /tmp/teaport-reconnect.XXXXXX)}"
SOCK="$OUT/gw.sock"
TONE="$OUT/tone440.wav"
STUB="$REPO/test/stub_brain.py"

for p in "$PORT" "$UAC_PORT"; do
  if [ "$p" = 5060 ]; then echo "refusing port 5060 (the production SIP port)" >&2; exit 2; fi
done
for f in "$GW" "$PJSUA"; do
  [ -n "$f" ] && [ -x "$f" ] || { echo "missing executable: '$f' (set GW/PJSUA)" >&2; exit 2; }
done
mkdir -p "$OUT"
rm -f "$OUT"/*.log "$OUT"/*.wav "$SOCK"

PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill -CONT "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done
  wait 2>/dev/null
}
trap cleanup EXIT

python3 "$REPO/test/gen_tone.py" "$TONE" --freq 440 --secs 2 >/dev/null

write_conf() {  # $1 = auto_answer
  cat >"$OUT/gw.conf" <<EOF
bind_addr = 127.0.0.1
sip_port = $PORT
id_uri = sip:svc@127.0.0.1:$PORT
register = false
uds_path = $SOCK
auto_answer = $1
log_level = 3
app_log_level = 3
# The canceller would treat the echoed tone as echo of itself; it is per call and
# untouched by the reconnect logic, so keep the media loop plain.
aec = false
EOF
}

start_gw() {  # $1 = log name, rest = VAR=value for the gateway's environment
  local log=$1; shift
  grep -qx "sip_port = $PORT" "$OUT/gw.conf" 2>/dev/null && grep -qx "register = false" "$OUT/gw.conf" \
    || { echo "refusing to start a gateway without the generated $OUT/gw.conf" >&2; exit 2; }
  rm -f "$SOCK"
  env "$@" "$GW" "$OUT/gw.conf" >"$OUT/$log" 2>&1 &
  GW_PID=$!; PIDS+=("$GW_PID")
  for _ in $(seq 1 100); do
    if grep -q "no config at" "$OUT/$log"; then
      kill -9 "$GW_PID"; echo "gateway fell back to its defaults; killed it" >&2; exit 2
    fi
    [ -S "$SOCK" ] && break; sleep 0.1
  done
  [ -S "$SOCK" ] || { echo "gateway never bound $SOCK" >&2; exit 1; }
}

GW_BAD_EXITS=""
stop_gw() {  # SIGTERM must end it with status 0, within 20 s
  local rc watchdog
  kill -TERM "$GW_PID" 2>/dev/null
  (sleep 20; kill -9 "$GW_PID" 2>/dev/null) & watchdog=$!
  wait "$GW_PID" 2>/dev/null; rc=$?
  kill "$watchdog" 2>/dev/null; wait "$watchdog" 2>/dev/null
  [ "$rc" = 0 ] || GW_BAD_EXITS="$GW_BAD_EXITS $rc"
}

brain() {  # $1 = name, rest = extra stub args; sets BRAIN_PID
  local name=$1; shift
  python3 "$STUB" --socket "$SOCK" --mode echo "$@" >"$OUT/$name.log" 2>&1 &
  BRAIN_PID=$!; PIDS+=("$BRAIN_PID")
  echo "  $(date +%T.%3N) started $name (pid $BRAIN_PID)"
}

killbrain() {  # $1 = pid, $2 = name
  kill -9 "$1" 2>/dev/null; wait "$1" 2>/dev/null
  echo "  $(date +%T.%3N) SIGKILLed $2"
}

uac() {  # $1 = call seconds, $2 = quit after, $3 = log name, $4 = rec file
  # Line-buffered, so the log survives the SIGKILL phase 5 ends it with.
  (sleep "$2"; echo q) | stdbuf -oL -eL "$PJSUA" \
      --null-audio --clock-rate 16000 --local-port "$UAC_PORT" --no-tcp --bound-addr 127.0.0.1 \
      --dis-codec opus --dis-codec speex --dis-codec G722 --dis-codec iLBC \
      --dis-codec GSM --play-file "$TONE" --auto-play \
      --rec-file "$4" --auto-rec --duration "$1" --app-log-level 3 \
      "sip:svc@127.0.0.1:$PORT" >"$OUT/$3" 2>&1 &
  UAC_PID=$!; PIDS+=("$UAC_PID")
}

wait_for() {  # $1 = file, $2 = regex, $3 = timeout s
  for _ in $(seq 1 $(( $3 * 10 ))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  return 1
}

write_conf true
echo "### gateway on 127.0.0.1:$PORT, socket $SOCK, logs in $OUT"
start_gw gateway.log

echo "### 1+2: mid-call restart, then two quick reconnects"
brain brain1; B1=$BRAIN_PID
wait_for "$OUT/brain1.log" "'type': 'hello'" 10 || echo "  (brain1 never got hello)"
uac 16 19 uac1.log "$OUT/rec1.wav"
wait_for "$OUT/brain1.log" "'state': 'confirmed'" 10 || echo "  (brain1 never saw confirmed)"
T_CALL=$(date +%s.%N)
sleep 4
killbrain "$B1" brain1; T_KILL=$(date +%s.%N)
sleep 2
brain brain2; B2=$BRAIN_PID; T_B2=$(date +%s.%N)
sleep 4
killbrain "$B2" brain2
brain brain3; B3=$BRAIN_PID
sleep 0.3
killbrain "$B3" brain3
echo "  $(date +%T.%3N) burst 50 frames of 1 kHz, then reconnect at once"
python3 - "$SOCK" >"$OUT/burst.log" 2>&1 <<'EOF'
import json, math, socket, struct, sys, time
frame = b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * 1000 * i / 16000)))
                 for i in range(320))
def conn():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.connect(sys.argv[1]); s.settimeout(0.5)
    ctl, deadline = [], time.monotonic() + 1.0
    # hello + call.incoming + call.state (the replay); give up after 1 s, so an
    # old gateway that sends hello alone still gets its burst
    while len(ctl) < 3 and time.monotonic() < deadline:
        try:
            d = s.recv(2048)
        except socket.timeout:
            break
        if d[0] == 0x01:
            ctl.append(json.loads(d[1:]))
    return s, ctl
s, ctl = conn(); print("burst conn:", ctl)
for _ in range(50):
    s.send(struct.pack("<BI", 0x21, ctl[1]["stream"]) + frame)
s.close()
t = time.monotonic()
s, ctl = conn(); print(f"reconnected {1000 * (time.monotonic() - t):.1f} ms later:", ctl)
s.close()
EOF
brain brain4; B4=$BRAIN_PID; T_B4=$(date +%s.%N)
wait "$UAC_PID" 2>/dev/null
wait_for "$OUT/brain4.log" "'state': 'disconnected'" 5 || echo "  (brain4 never saw disconnected)"

echo "### 3: reconnect with no call up"
killbrain "$B4" brain4
brain brain5; B5=$BRAIN_PID
wait_for "$OUT/brain5.log" "'type': 'hello'" 10 || echo "  (brain5 never got hello)"

echo "### 4: the caller hangs up while no brain is connected"
uac 6 8 uac2.log "$OUT/rec2.wav"
wait_for "$OUT/brain5.log" "'state': 'confirmed'" 10 || echo "  (brain5 never saw confirmed)"
sleep 2
killbrain "$B5" brain5
wait "$UAC_PID" 2>/dev/null
echo "  $(date +%T.%3N) the caller hung up"
brain brain6 --hangup-after 2; B6=$BRAIN_PID
wait_for "$OUT/brain6.log" "'type': 'hello'" 10 || echo "  (brain6 never got hello)"

echo "### 5: the brain hangs up and dies at once, BYE left unanswered"
uac 30 32 uac3.log "$OUT/rec3.wav"
wait_for "$OUT/brain6.log" "'state': 'confirmed'" 10 || echo "  (brain6 never saw confirmed)"
kill -STOP "$UAC_PID"; echo "  $(date +%T.%3N) froze the caller's UA (SIGSTOP): it cannot answer a BYE"
wait_for "$OUT/brain6.log" "sending call.hangup" 10 || echo "  (brain6 never hung up)"
killbrain "$B6" brain6
brain brain7; B7=$BRAIN_PID
wait_for "$OUT/brain7.log" "'type': 'hello'" 10 || echo "  (brain7 never got hello)"
sleep 1
T_THAW=$(date +%T.%3N); kill -CONT "$UAC_PID"; echo "  $T_THAW thawed the caller's UA (SIGCONT)"
wait_for "$OUT/uac3.log" "Call [0-9]+ is DISCONNECTED" 10 || echo "  (the UA never saw the BYE)"
kill -9 "$UAC_PID" 2>/dev/null; wait "$UAC_PID" 2>/dev/null
killbrain "$B7" brain7
stop_gw

echo "### 6: connect during call setup (auto_answer=false)"
write_conf false
start_gw gateway_setup.log
uac 6 8 uac4.log "$OUT/rec4.wav"
wait_for "$OUT/gateway_setup.log" '\[call\] incoming' 10 || echo "  (the INVITE never arrived)"
sleep 0.5
brain brain8 --answer; B8=$BRAIN_PID
wait "$UAC_PID" 2>/dev/null
wait_for "$OUT/brain8.log" "'state': 'disconnected'" 5 || echo "  (brain8 never saw disconnected)"
killbrain "$B8" brain8
stop_gw

echo "### 7: deterministic races (test hooks: incoming + handshake delays)"
write_conf true
start_gw gateway_hooks.log TEAPORT_SIP_TEST_INCOMING_DELAY_MS=1500 \
  TEAPORT_SIP_TEST_HANDSHAKE_DELAY_MS=1500
uac 14 16 uac5.log "$OUT/rec5.wav"
wait_for "$OUT/gateway_hooks.log" '\[call\] incoming' 10 || echo "  (the INVITE never arrived)"
sleep 0.3
echo "  7a: connecting inside the incoming-delay window"
brain brainA; BA=$BRAIN_PID
wait_for "$OUT/brainA.log" "'state': 'confirmed'" 10 || echo "  (brainA never saw confirmed)"
sleep 1
killbrain "$BA" brainA
echo "  7c: a client that disconnects mid-handshake"
python3 - "$SOCK" >"$OUT/midhandshake.log" 2>&1 <<'EOF'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect(sys.argv[1]); s.settimeout(1)
print("got:", s.recv(2048)[1:].decode())   # hello; the replay is 1.5 s behind it
time.sleep(0.3)
s.close(); print("closed mid-handshake")
EOF
brain brainD; BD=$BRAIN_PID
wait_for "$OUT/brainD.log" "first audio_in" 10 || echo "  (brainD never got audio)"
wait "$UAC_PID" 2>/dev/null
wait_for "$OUT/brainD.log" "'state': 'disconnected'" 5 || echo "  (brainD never saw disconnected)"
killbrain "$BD" brainD
stop_gw

echo "### 8: a handshake frame dropped with the brain still connected (test hook)"
start_gw gateway_fail.log TEAPORT_SIP_TEST_FAIL_HANDSHAKE_FRAME=3
uac 12 14 uac6.log "$OUT/rec6.wav"
wait_for "$OUT/gateway_fail.log" 'state=confirmed' 10 || echo "  (the call never confirmed)"
brain brainB; BB=$BRAIN_PID
for _ in $(seq 1 80); do kill -0 "$BB" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$BB" 2>/dev/null; then
  echo "  brainB is still connected 8 s later (the gateway kept a half-synchronized connection)"
fi
killbrain "$BB" brainB
brain brainC; BC=$BRAIN_PID
wait_for "$OUT/brainC.log" "first audio_in" 10 || echo "  (brainC never got audio)"
wait "$UAC_PID" 2>/dev/null
killbrain "$BC" brainC
stop_gw
trap - EXIT

echo
echo "### gateway log (connects, replays, call states)"
grep -hE "\[gw\] (brain|READY|TEST)|\[call\] .*state=|\[uds\] brain" "$OUT/gateway.log" "$OUT/gateway_setup.log" "$OUT/gateway_hooks.log" "$OUT/gateway_fail.log"
echo
for b in brain1 brain2 brain3 brain4 brain5 brain6 brain7 brain8 brainA brainB brainC brainD; do
  echo "### $b"
  grep -E "control:|first audio_in|sending|closed|SUMMARY" "$OUT/$b.log" | grep -v "^\s*\[stub_brain\]   ctl:"
done
echo "### burst client"
cat "$OUT/burst.log"
echo "### mid-handshake client"
cat "$OUT/midhandshake.log"

echo
echo "### caller recording (rec1.wav): RMS per 0.5 s, '#' = the echoed tone is back"
python3 - "$OUT/rec1.wav" "$T_CALL" "$T_KILL" "$T_B2" "$T_B4" <<'EOF'
import sys, wave
import numpy as np
path, t_call, t_kill, t_b2, t_b4 = sys.argv[1], *map(float, sys.argv[2:])
with wave.open(path) as w:
    rate = w.getframerate()
    x = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2").astype(float)
win = rate // 2
rms = [float(np.sqrt(np.mean(x[i:i + win] ** 2))) for i in range(0, len(x) - win + 1, win)]
print("".join("#" if r > 500 else "." for r in rms))
print(f"(brain1 killed ~{t_kill - t_call:.1f}s after confirmed, brain2 started "
      f"~{t_b2 - t_call:.1f}s, brain4 ~{t_b4 - t_call:.1f}s)")
EOF

echo
echo "### checks"
fail=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
first() { grep -m1 "first audio_in" "$OUT/$1.log"; }
check "every gateway exited 0 on SIGTERM${GW_BAD_EXITS:+ (got:$GW_BAD_EXITS)}" '[ -z "$GW_BAD_EXITS" ]'
# shellcheck disable=SC2034  # used in the eval of check()
REPLAYED="('hello', None, None), ('call.incoming', None, True), ('call.state', 'confirmed', True)]"
# shellcheck disable=SC2034
NOREPLAY="'type': 'call\.[a-z]*'.*'replay': True"
check "brain2 was replayed the call before its first audio_in" \
  "first brain2 | grep -qF \"\$REPLAYED\""
check "brain4 (after two quick reconnects) was replayed the call before its first audio_in" \
  "first brain4 | grep -qF \"\$REPLAYED\""
check "brain4 got the live disconnected (no replay flag)" \
  "grep \"'state': 'disconnected'\" \"$OUT/brain4.log\" | grep -vq replay"
check "brain1 (connected before the call) got it live, no replay flag" \
  "first brain1 | grep -qF \"('hello', None, None), ('call.incoming', None, False)\""
check "hello advertises the replay (\"replay\": true)" \
  "grep -m1 'control:' \"$OUT/brain1.log\" | grep -q \"'type': 'hello'.*'replay': True\""
check "brain5 (no call up) got hello and no replay" \
  "grep -m1 'control:' \"$OUT/brain5.log\" | grep -q \"'hello'\" && ! grep -qE \"\$NOREPLAY\" \"$OUT/brain5.log\""
check "brain6 (the call ended while no brain was up) got hello and no replay" \
  "grep -m1 'control:' \"$OUT/brain6.log\" | grep -q \"'hello'\" && ! grep -qE \"\$NOREPLAY\" \"$OUT/brain6.log\""
check "brain7 (the brain hung up and died) got hello and nothing else" \
  "[ \"\$(grep -c 'control:' \"$OUT/brain7.log\")\" = 1 ] && grep -q \"control: {'type': 'hello'\" \"$OUT/brain7.log\""
check "...while the BYE was still unanswered (the UA saw it only after SIGCONT at $T_THAW)" \
  "t=\$(grep -m1 -E '^[0-9:.]+ .*Call [0-9]+ is DISCONNECTED' \"$OUT/uac3.log\" | awk '{print \$1}'); [ -n \"\$t\" ] && ! [[ \"\$t\" < \"$T_THAW\" ]]"
check "brain8 (connected while it rang) was replayed state=early" \
  "grep -q \"'state': 'early', 'replay': True\" \"$OUT/brain8.log\""
check "6: the caller got 180 Ringing before the 200 OK" \
  "awk '/state changed to EARLY \\(180 Ringing\\)/{e=NR} /state changed to CONFIRMED/{c=NR} END{exit !(e && c && e < c)}' \"$OUT/uac4.log\""
check "brain8 answered and got confirmed live (no replay flag)" \
  "grep \"'state': 'confirmed'\" \"$OUT/brain8.log\" | grep -vq replay"
check "7a: the replay raced pjsua's first state (gateway replayed with none sent yet)" \
  "grep -q 'replay of call .* (state=none sent yet)' \"$OUT/gateway_hooks.log\""
check "7a: brainA got 'incoming' exactly once, live, after the replay" \
  "[ \"\$(grep -c \"'state': 'incoming'\" \"$OUT/brainA.log\")\" = 1 ] && first brainA | grep -qF \"[('hello', None, None), ('call.incoming', None, True), ('call.state', 'incoming', False)\""
check "7c: the replay to the vanished client failed and the gateway dropped it" \
  "grep -q 'handshake frame 2 NOT delivered; dropping' \"$OUT/gateway_hooks.log\""
check "7c: brainD, the next brain, got the full replay before its first audio_in" \
  "first brainD | grep -qF \"\$REPLAYED\""
check "8: the gateway dropped the half-sent handshake instead of opening it" \
  "grep -q 'handshake frame 3 NOT delivered; dropping the connection' \"$OUT/gateway_fail.log\""
check "8: brainB got hello + call.incoming, then EOF, and no audio_in at all" \
  "grep -q 'gateway closed socket' \"$OUT/brainB.log\" && grep -q 'SUMMARY audio_in=0 ' \"$OUT/brainB.log\" && [ \"\$(grep -c 'control:' \"$OUT/brainB.log\")\" = 2 ]"
check "8: brainC, the reconnect, got the full replay before its first audio_in" \
  "first brainC | grep -qF \"\$REPLAYED\""
check "the burst's tail was flushed (>= 40 playout frames)" \
  "grep -oE 'flushed [0-9]+ playout' \"$OUT/gateway.log\" | awk '{print \$2}' | sort -n | tail -1 | awk '{exit !(\$1 >= 40)}'"
check "the caller heard at most 3 frames (60 ms) of the flushed 1 kHz burst" \
  "python3 -c \"
import wave,sys,numpy as np
w=wave.open('$OUT/rec1.wav'); r=w.getframerate()
x=np.frombuffer(w.readframes(w.getnframes()),dtype='<i2').astype(float)
n=r//50; f=np.fft.rfftfreq(n,1/r); k=np.argmin(abs(f-1000)); j=np.argmin(abs(f-440))
hits=0
for i in range(0,len(x)-n,n):
    s=abs(np.fft.rfft(x[i:i+n]))
    hits+= s[k]>1000*n/2 and s[k]>2*s[j]
print('1 kHz frames heard:',hits); sys.exit(0 if hits<=3 else 1)\""
check "the echoed tone came back after the mid-call restart" \
  "python3 -c \"
import wave,sys,numpy as np
w=wave.open('$OUT/rec1.wav'); r=w.getframerate()
x=np.frombuffer(w.readframes(w.getnframes()),dtype='<i2').astype(float)
t=$T_B2-$T_CALL+1.5
seg=x[int(t*r):int((t+2)*r)]
sys.exit(0 if len(seg) and np.sqrt(np.mean(seg**2))>500 else 1)\""
echo
[ "$fail" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
echo "logs in $OUT"
exit "$fail"
