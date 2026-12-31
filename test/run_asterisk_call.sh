#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# One call through a PBX: the gateway and pjsua both REGISTER to Asterisk (in Docker, on
# UDP :5062), pjsua dials the gateway's extension, 1000, and the recording must carry the
# tone back. The passwords are docker/asterisk/pjsip.conf's test fixtures.
#
#   bash test/run_asterisk_call.sh      env: GW, PJSUA, OUT, PORT, UAC_PORT, DOCKER
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/call_common.sh"
PORT="${PORT:-5066}"
AST="$REPO/docker/asterisk/run.sh"

cat >"$OUT/gateway.conf" <<EOF
bind_addr = 0.0.0.0
sip_port = $PORT
id_uri = sip:gateway@127.0.0.1
register = true
registrar_uri = sip:127.0.0.1:5062
realm = *
username = gateway
password = gwpass123
reg_timeout = 120
uds_path = $SOCK
auto_answer = true
EOF
trap 'cleanup; bash "$AST" down' EXIT
bash "$AST" up || exit 1
start_gateway "$OUT/gateway.conf"
start_brain
for _ in $(seq 1 40); do
  grep -qF '[reg] REGISTERED' "$OUT/gateway.log" && break
  sleep 0.5
done
grep -qF '[reg] REGISTERED' "$OUT/gateway.log" || { echo "FAIL: the gateway did not register"; exit 1; }
call_and_record "${UAC_PORT:-6066}" sip:1000@127.0.0.1:5062 \
  --id sip:uac@127.0.0.1 --registrar sip:127.0.0.1:5062 \
  --realm '*' --username uac --password uacpass123
finish
