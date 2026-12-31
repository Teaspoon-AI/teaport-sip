#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Call setup/teardown stress against a hand-launched gateway: no registration, a
# private socket, a throwaway SIP port. Exits non-zero if the gateway crashed,
# stopped answering, reported an AddressSanitizer error, or did not shut down
# cleanly within 10 s -- and also if the run proved nothing: every call must
# have wired the tap, created a WebRTC canceller (not the default suppressor
# fallback) and destroyed it at hangup, and carried audio back to the caller.
# Safe to run beside a live gateway: it never binds 5060 and never uses a live
# conf or socket.
#
#   bash test/run_teardown_stress.sh                      # 200 calls, caller BYE
#   bash test/run_teardown_stress.sh -m mixed -n 500      # caller + gateway hangups
#   bash test/run_teardown_stress.sh -b /path/teaport-sip -p 5072 -- --max-gap 0.002
#
#   -b BINARY  gateway binary (default: build/teaport-sip)
#   -p PORT    SIP port on 127.0.0.1 (default 5070; 5060 is refused)
#   -n N       calls (default 200)
#   -m MODE    caller  = the UAC hangs up (BYE), brain = test/stub_brain.py echo
#              gateway = the brain sends call.hangup (stress_teardown.py is the brain)
#              mixed   = either, chosen per call
#   -a on|off  echo canceller (default on; the race needs it on)
#   -k         keep the run directory (logs, conf) even on success
#   extra args after -- go to test/stress_teardown.py
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
bin="$repo/build/teaport-sip"; port=5070; cycles=200; mode=caller; aec=true; keep=0
while getopts "b:p:n:m:a:kh" o; do
  case "$o" in
    b) bin="$OPTARG" ;; p) port="$OPTARG" ;; n) cycles="$OPTARG" ;;
    m) mode="$OPTARG" ;; a) [ "$OPTARG" = off ] && aec=false || aec=true ;;
    k) keep=1 ;; *) sed -n '2,/^set -uo/p' "$0" | sed '$d'; exit 2 ;;
  esac
done
shift $((OPTIND - 1)); [ "${1:-}" = "--" ] && shift

die() { echo "run_teardown_stress: $*" >&2; exit 2; }
[ -x "$bin" ] || die "no gateway binary at $bin (build it, or pass -b)"
[ "$port" != 5060 ] || die "refusing port 5060: that is the live line's port"
case "$mode" in caller|gateway|mixed) ;; *) die "bad -m $mode" ;; esac
if ss -Hlun "sport = :$port" 2>/dev/null | grep -q .; then die "UDP $port is in use"; fi

run="$(mktemp -d "${TMPDIR:-/tmp}/teardown-stress.XXXXXX")"
sock="$run/gw.sock"
# sun_path is 108 bytes; the gateway would only say "path too long" in its log.
[ "${#sock}" -lt 100 ] || { rm -rf "$run"; die "socket path too long ($sock): point TMPDIR somewhere shorter"; }
cat > "$run/gw.conf" <<CONF
bind_addr     = 127.0.0.1
sip_port      = $port
id_uri        = sip:svc@127.0.0.1
register      = false
uds_path      = $sock
auto_answer   = true
log_level     = 3
app_log_level = 3
aec           = $aec
aec_tail_ms   = 256
CONF

# If the binary is ASan-instrumented, stop at the first error and keep the report.
export ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1:detect_leaks=0:log_path=$run/asan}"
"$bin" "$run/gw.conf" > "$run/gateway.log" 2>&1 &
gw=$!
for _ in $(seq 1 100); do [ -S "$sock" ] && break; sleep 0.05; done
if [ ! -S "$sock" ]; then
  kill -KILL "$gw" 2>/dev/null; wait "$gw" 2>/dev/null
  tail -20 "$run/gateway.log" >&2
  die "gateway never opened $sock within 5 s (logs: $run)"
fi

brain=""; brainargs=()
if [ "$mode" = caller ]; then
  python3 "$repo/test/stub_brain.py" --socket "$sock" --mode echo > "$run/brain.log" 2>&1 &
  brain=$!
  sleep 0.5
else
  brainargs=(--brain "$sock")
fi

# Every call has its own timeouts in stress_teardown.py; this is the backstop.
timeout --kill-after=10 $((cycles * 15 + 60)) \
  python3 "$repo/test/stress_teardown.py" --target "127.0.0.1:$port" --cycles "$cycles" \
  --hangup "$mode" "${brainargs[@]}" "$@" > "$run/result.json" 2> "$run/stress.log"
stress_rc=$?

sleep 0.3
gw_state=alive
if kill -0 "$gw" 2>/dev/null; then
  kill -TERM "$gw"
  for _ in $(seq 1 100); do kill -0 "$gw" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$gw" 2>/dev/null; then
    kill -KILL "$gw"; wait "$gw" 2>/dev/null; gw_rc=137; gw_state=HUNG-ON-SIGTERM
  else
    wait "$gw"; gw_rc=$?
  fi
else
  wait "$gw"; gw_rc=$?; gw_state=DEAD
fi
[ -n "$brain" ] && { kill "$brain" 2>/dev/null; wait "$brain" 2>/dev/null; }

asan="$(cat "$run"/asan* 2>/dev/null | grep -m1 -oE 'AddressSanitizer: [a-z-]+' || true)"

# Did the run exercise what it claims to? One tap, one canceller up and one
# canceller down per call; the default-suppressor fallback counts as a failure.
calls="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("cycles_ok", 0))' \
         "$run/result.json" 2>/dev/null || echo 0)"
n() { grep -oF -- "$1" "$run/gateway.log" | wc -l; }
tap=$(n "media active, tap wired"); up=$(n "[aec] enabled backend=webrtc")
down=$(n "[aec] echo canceller destroyed"); fallback=$(n "[aec] enabled backend=default")
off=$(n "[aec] disabled")
coverage=ok
if [ "$stress_rc" -ne 0 ]; then coverage="not checked: the harness failed"
elif [ "$calls" -lt 1 ] || [ "$tap" -ne "$calls" ]; then coverage="tap wired $tap/$calls"
elif [ "$aec" = true ] && [ "$fallback" -ne 0 ]; then coverage="$fallback calls fell back to backend=default"
elif [ "$aec" = true ] && { [ "$up" -ne "$calls" ] || [ "$down" -ne "$calls" ]; }; then
  coverage="canceller up $up / down $down / calls $calls"
elif [ "$aec" = false ] && [ "$off" -ne "$calls" ]; then coverage="aec disabled $off/$calls"
fi

verdict=PASS
{ [ "$stress_rc" -ne 0 ] || [ "$gw_state" != alive ] || [ "$gw_rc" -ne 0 ] || [ -n "$asan" ] \
  || [ "$coverage" != ok ]; } && verdict=FAIL

echo "$verdict: $(basename "$bin") mode=$mode aec=$aec gateway=$gw_state exit=$gw_rc" \
     "calls=$calls coverage=\"$coverage\" ${asan:+asan=\"$asan\" }result=$(cat "$run/result.json")"
if [ "$verdict" = FAIL ]; then
  echo "  last gateway lines:"; tail -8 "$run/gateway.log" | sed 's/^/    /'
  echo "  last harness lines:"; tail -3 "$run/stress.log" | sed 's/^/    /'
  [ -n "$asan" ] && { echo "  ASan report:"; cat "$run"/asan* | sed -n '1,25p' | sed 's/^/    /'; }
  echo "  logs: $run"
  exit 1
fi
if [ "$keep" = 1 ]; then echo "  logs: $run"; else rm -rf "$run"; fi
exit 0
