#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# One call by IP address, no registrar: pjsua plays a 440 Hz tone, the stub brain echoes
# it through the gateway, and the recording must carry the tone back.
#
#   bash test/run_direct_call.sh        env: GW, PJSUA, OUT, PORT, UAC_PORT
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/call_common.sh"
PORT="${PORT:-5066}"

cat >"$OUT/gateway.conf" <<EOF
bind_addr = 127.0.0.1
sip_port = $PORT
register = false
uds_path = $SOCK
auto_answer = true
EOF
start_gateway "$OUT/gateway.conf"
start_brain
call_and_record "${UAC_PORT:-6066}" "sip:svc@127.0.0.1:$PORT"
finish
