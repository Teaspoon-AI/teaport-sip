#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Starts and stops the Asterisk registrar for test/run_asterisk_call.sh. Host networking
# keeps the SIP and RTP addressing simple: Asterisk listens on UDP :5062.
#
# Usage: run.sh up | down | cli "<asterisk command>"
#   DOCKER="sudo docker" if your user cannot reach the Docker daemon.
set -uo pipefail

read -ra DOCKER <<<"${DOCKER:-docker}"
NAME="teaport-asterisk"
IMAGE="${IMAGE:-andrius/asterisk:latest}"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "${1:-}" in
  up)
    "${DOCKER[@]}" rm -f "$NAME" >/dev/null 2>&1
    "${DOCKER[@]}" run -d --name "$NAME" --network host \
      -v "$HERE/pjsip.conf:/etc/asterisk/pjsip.conf:ro" \
      -v "$HERE/extensions.conf:/etc/asterisk/extensions.conf:ro" \
      "$IMAGE" || exit 1
    echo "waiting for Asterisk..."
    for _ in $(seq 1 30); do
      "${DOCKER[@]}" exec "$NAME" asterisk -rx "core waitfullybooted" >/dev/null 2>&1 && exit 0
      sleep 1
    done
    echo "Asterisk did not come up in 30 s; see: ${DOCKER[*]} logs $NAME" >&2
    exit 1
    ;;
  down) "${DOCKER[@]}" rm -f "$NAME" >/dev/null 2>&1 || true ;;
  cli)  "${DOCKER[@]}" exec "$NAME" asterisk -rx "${2:?need a command}" ;;
  *)    echo "usage: $0 up | down | cli \"<command>\"" >&2; exit 2 ;;
esac
