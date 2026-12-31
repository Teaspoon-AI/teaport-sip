#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# deploy_idle_check.sh - what scripts/deploy-gateway.sh takes for an idle line. A restart
# during a call drops it, and part of the journal the script reads is text a caller chose:
# only whole lines of the gateway's own may count, and what does not add up is a call.
#
# Runs `deploy-gateway.sh status` on made-up journals, with stand-ins for systemctl and
# journalctl, and a process that holds the sockets a gateway would. Needs no gateway. 5 s.
set -u
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/tsip-idle.XXXXXX")"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; rm -rf "$work"' EXIT
fail=0

hold='import socket, sys, time
while True:  # as many adjacent UDP ports as asked for
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(int(sys.argv[1]))]
    try:
        socks[0].bind(("127.0.0.1", 0))
        for i, s in enumerate(socks[1:], 1): s.bind(("127.0.0.1", socks[0].getsockname()[1] + i))
        break
    except (OSError, OverflowError):
        pass
print("up", flush=True); time.sleep(60)'
process() {  # NAME SOCKETS: a process with that many UDP sockets; its pid is in $work/NAME.pid
  python3 -c "$hold" "$2" >"$work/$1.up" & pids+=($!); echo $! >"$work/$1.pid"
  for _ in $(seq 50); do [ -s "$work/$1.up" ] && return; sleep 0.1; done
}
process sip 1; process media 2
sleep 60 & pids+=($!); echo $! >"$work/none.pid"

printf '#!/bin/sh\ncase "$*" in *MainPID*) cat "%s/pid" ;; esac\n' "$work" >"$work/systemctl"
printf '#!/bin/sh\ncat "%s/journal"\n' "$work" >"$work/journalctl"
chmod +x "$work/systemctl" "$work/journalctl"

# expect idle|busy NAME [PROCESS]: the journal is on stdin, printf escapes and all.
expect() {
  local want="$1" name="$2" got=busy
  printf '%b\n' "$(cat)" >"$work/journal"
  cp "$work/${3:-sip}.pid" "$work/pid"
  TEAPORT_SIP_SYSTEMCTL="$work/systemctl" TEAPORT_SIP_JOURNALCTL="$work/journalctl" \
    TEAPORT_SIP_LIVE="$work/live" TEAPORT_SIP_RELEASES="$work/releases" \
    bash "$repo/scripts/deploy-gateway.sh" status >"$work/out" 2>&1
  grep -q '^  idle: ' "$work/out" && got=idle
  if [ "$got" = "$want" ]; then printf '  ok    %s\n' "$name"; return; fi
  fail=1; printf '  FAIL  %s: %s, expected %s\n' "$name" "$got" "$want"
  sed -n '/^line:/,$s/^/        | /p' "$work/out"
}

ready='[gw] ready. auto_answer=on uds=/run/teaport/teaport-sip.sock'
in_() { printf '[call] incoming from "A (home)" <sip:a@example.com> -> <sip:b@example.com> (id=%s)' "$1"; }
st() { printf '[call] %s state=%s (%s)' "$1" "$2" "${3:-CONFIRMED}"; }
gone() { st "$1" disconnected DISCONNECTED; }
up() { in_ "$1"; printf '\n'; st "$1" incoming INCOMING; printf '\n'; st "$1" confirmed; }

expect busy "no ready line" <<<"[gw] PJSUA2 started"
expect idle "no call yet" <<<"$ready"
expect idle "a call that ended" <<<"$ready
$(up a1@example.com)
$(gone a1@example.com)"
expect busy "a call that is up" <<<"$ready
$(up a1@example.com)"
expect busy "a call that has only come in" <<<"$ready
$(in_ a1@example.com)"
expect busy "the second call is up, the first ended" <<<"$ready
$(up a1@example.com)
$(gone a1@example.com)
$(up b2@example.com)"
expect busy "a second call with the Call-ID of one that ended" <<<"$ready
$(up a1@example.com)
$(gone a1@example.com)
$(in_ a1@example.com)"
expect idle "both with the same Call-ID ended" <<<"$ready
$(up a1@example.com)
$(gone a1@example.com)
$(up a1@example.com)
$(gone a1@example.com)"
expect busy "a state line inside another line does not end a call" <<<"$ready
$(up a1@example.com)
 $(gone a1@example.com)
Subject: $(gone a1@example.com)"
expect busy "a state line with more behind it does not end a call" <<<"$ready
$(up a1@example.com)
$(gone a1@example.com) or so"
expect busy "a ready line inside another line" <<<"X: $ready"
# As 0.7.0 prints them: the Call-ID as it came.
expect idle "0.7.0: an ended call with an odd Call-ID" <<<"$ready
$(up 'a (1) \\x1b[31m b')
$(gone 'a (1) \\x1b[31m b')"
expect busy "0.7.0: a Call-ID that reads like the end of its call" <<<"$ready
$(up 'a1 state=disconnected (DISCONNECTED)')"
expect busy "0.7.0: a Call-ID that reads like the end of another call" <<<"$ready
$(up a1@example.com)
$(in_ 'a1@example.com state=disconnected (DISCONNECTED)')"
expect busy "0.7.0: a Call-ID with parentheses, up" <<<"$ready
$(up 'a(1)')"
expect busy "0.7.0: a Call-ID with an escape, up" <<<"$ready
$(up 'a\\x1b[31m')"
if grep -q $'\x1b' "$work/out"; then fail=1; echo "  FAIL  a Call-ID's escape reaches the terminal"
else echo "  ok    ...shown without the escape"; fi
# The sockets.
expect busy "a call's media sockets, whatever the journal says" media <<<"$ready"
expect busy "no socket to be seen" none <<<"$ready"

if [ "$fail" = 0 ]; then echo PASS; else echo FAIL; fi
exit "$fail"
