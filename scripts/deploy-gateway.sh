#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# deploy-gateway.sh -- swap the gateway binary behind a live teaport-sip unit,
# and swap it back. docs/DEPLOY.md is the walkthrough; this script carries the
# checks, so that no step depends on a variable left over from an earlier shell.
#
#   deploy-gateway.sh status                 read-only: what runs, what the unit
#                                            path points at, is a call up
#   deploy-gateway.sh preserve               one-time: copy the live binary (a plain
#                                            file) into the releases dir, so there
#                                            is something to roll back to
#   deploy-gateway.sh stage <built-binary>   copy a build into releases/<version>/
#   deploy-gateway.sh switch [--dry-run] <release>
#                                            point the unit at releases/<release>/
#                                            and restart the pair -- deploy and
#                                            rollback are the same command
#
# `switch` refuses unless: the target exists, is executable and identifies
# itself; it accepts the unit's config with no warnings (--check-config, on builds
# that have it); the unit's path is already a symlink (run `preserve` first); and
# the running gateway has no call up. The idle check runs again in the same command
# as the restart, then the script waits for the new process and checks that its
# /proc/<pid>/exe is the target. --dry-run does every check and changes nothing.
#
# Defaults match the teaport appliance; the TEAPORT_SIP_* variables exist to
# rehearse against throwaway units (systemctl --user), never to aim elsewhere.
set -uo pipefail

LIVE="${TEAPORT_SIP_LIVE:-$HOME/teaport-sip/build/teaport-sip}"   # the unit's ExecStart
REL="${TEAPORT_SIP_RELEASES:-$HOME/teaport-sip-releases}"
GW_UNIT="${TEAPORT_SIP_UNIT:-teaport-sip.service}"
SYSTEMCTL="${TEAPORT_SIP_SYSTEMCTL:-systemctl}"           # queries
# The brain the gateway serves, for the report and the hints only: `switch` restarts
# the gateway alone. The SIP brain runs inside teaport-brain.service,
# which reconnects to the gateway's socket by itself; restarting it would also end a
# local conversation. An older appliance's teaport-sip-brain.service has BindsTo= on
# the gateway, so a gateway restart still takes it along.
if [ -n "${TEAPORT_SIP_BRAIN_UNIT:-}" ]; then BRAIN_UNIT="$TEAPORT_SIP_BRAIN_UNIT"
elif $SYSTEMCTL cat teaport-sip-brain.service >/dev/null 2>&1; then BRAIN_UNIT=teaport-sip-brain.service
else BRAIN_UNIT=teaport-brain.service
fi
RESTART="${TEAPORT_SIP_RESTART:-sudo systemctl restart}"   # the one mutating call
JOURNALCTL="${TEAPORT_SIP_JOURNALCTL:-journalctl}"

say() { printf '%s\n' "$*"; }
die() { printf 'deploy-gateway: %s\n' "$*" >&2; exit 1; }

# A very old binary does not know --version: it would take it for a config path and start
# a gateway on :5060 -- so never run one that lacks the string.
has_version_flag() { grep -qaF -- 'teaport-sip %s' "$1"; }

# Current builds validate a config without starting
# (--check-config). Older ones would read the flag as a config path and start a
# gateway on the defaults, so it is only ever passed to a binary that contains it.
has_check_config() { grep -qaF -- '--check-config' "$1"; }

# The config the unit runs the gateway with: the argument after the binary in its
# ExecStart (TEAPORT_SIP_CONF overrides, for rehearsals).
unit_conf() {
  if [ -n "${TEAPORT_SIP_CONF:-}" ]; then printf '%s\n' "$TEAPORT_SIP_CONF"; return; fi
  $SYSTEMCTL show -p ExecStart --value "$GW_UNIT" 2>/dev/null \
    | sed -nE 's/.*argv\[\]=[^ ;]+ ([^ ;]+).*/\1/p' | head -1
}

# Prints how a binary identifies itself; fails if it cannot.
identify() {
  local bin="$1" dir v
  dir="$(dirname "$bin")"
  [ -f "$bin" ] && [ -x "$bin" ] || { say "not an executable file: $bin"; return 1; }
  if has_version_flag "$bin"; then
    v="$(timeout 5 "$bin" --version 2>/dev/null)" || { say "$bin --version failed"; return 1; }
    case "$v" in "teaport-sip "?*) ;; *) say "$bin --version said: '$v'"; return 1 ;; esac
    say "$v (md5 $(md5sum < "$bin" | cut -c1-8))"
  elif [ -s "$dir/VERSION" ] && [ -s "$dir/md5" ] && [ "$(md5sum < "$bin" | cut -d' ' -f1)" = "$(cat "$dir/md5")" ]; then
    say "$(cat "$dir/VERSION") (md5 $(cut -c1-8 < "$dir/md5"), pre-stamp binary: no --version)"
  else
    say "$bin has no --version and no matching VERSION/md5 beside it"; return 1
  fi
}

gw_pid() { local p; p="$($SYSTEMCTL show -p MainPID --value "$GW_UNIT" 2>/dev/null)"; echo "${p:-0}"; }

# Returns 0 only when the RUNNING gateway provably has no call up. Evidence:
#  - its own "[gw] ready" line is in the journal for its pid (so the journal is
#    readable and has not rotated past its start -- otherwise "no calls seen"
#    means nothing),
#  - every call it logged as incoming has its "[call] <id> state=disconnected" line,
#  - no RTP/RTCP socket pair (adjacent UDP ports) held by the process: pjsua opens
#    them per call and closes them at hangup, so this holds even if journald
#    dropped lines, or at log level 4, where a caller's own text is in the journal.
# Only whole lines of the gateway's own count, from "[call]" at the start to the end. The
# Call-ID in them is the caller's: one word from 0.7.1 on, but 0.7.0 printed it as it came,
# spaces and all. Whatever does not add up is a call that is up.
open_calls() {
  LC_ALL=C awk '
    /^\[call\] incoming from / {
      id = match($0, /.*\(id=/) ? substr($0, RLENGTH + 1) : "?)"
      sub(/\)$/, "", id); up[id]++; next
    }
    /^\[call\] .* state=[a-z]+ \([A-Z]*\)$/ {
      match($0, /.* state=/)
      id = substr($0, 8, RLENGTH - 14); split(substr($0, RLENGTH + 1), s, " ")
      if (s[1] != "disconnected") { if (up[id] < 1) up[id] = 1 }
      else if (up[id] > 0) up[id]--
      last[id] = s[1]
    }
    END {
      for (id in up) if (up[id] > 0) {
        shown = substr(id, 1, 96); gsub(/[^ -~]/, "?", shown)
        print "    " shown " (" (last[id] == "" ? "incoming" : last[id]) ")"
      }
    }'
}

idle_check() {
  local pid log calls socks pairs
  pid="$(gw_pid)"
  if [ "$pid" = 0 ]; then say "  $GW_UNIT is not running: no call to interrupt"; return 0; fi
  log="$($JOURNALCTL -b -u "$GW_UNIT" _PID="$pid" -o cat --no-pager 2>/dev/null)"
  if ! grep -q '^\[gw\] ready\.' <<<"$log"; then
    say "  cannot see pid $pid's '[gw] ready' line in the journal (unreadable, rotated, or still"
    say "  starting): refusing to call the line idle"
    return 1
  fi
  if ! calls="$(open_calls <<<"$log")"; then
    say "  could not read the calls out of the journal: refusing to call the line idle"; return 1
  fi
  socks="$(ss -Huanp 2>/dev/null | awk -v p="pid=$pid," 'index($0, p) {n = split($4, a, ":"); print a[n]}' | sort -n)"
  pairs="$(awk 'NR > 1 && $1 == prev + 1 {c++} {prev = $1} END {print c + 0}' <<<"$socks")"
  if [ -n "$calls" ]; then say "  call(s) up on pid $pid:"; say "$calls"; return 1; fi
  if [ "$pairs" -gt 0 ]; then say "  pid $pid holds $pairs RTP/RTCP socket pair(s): a call's media is up"; return 1; fi
  if [ -z "$socks" ]; then  # not even its SIP socket
    say "  cannot see pid $pid's sockets (is ss installed, and are you its user?): refusing to call the line idle"
    return 1
  fi
  say "  idle: pid $pid is ready, every call it logged is disconnected, no media sockets"
  return 0
}

cmd_status() {
  say "unit path:  $LIVE"
  if [ -L "$LIVE" ]; then say "  -> $(readlink "$LIVE")  (resolves: $(readlink -e "$LIVE" || echo DANGLING))"
  elif [ -f "$LIVE" ]; then say "  plain file (not staged under $REL yet: run '$0 preserve' before a switch)"
  else say "  MISSING"; fi
  [ -e "$LIVE" ] && say "  $(identify "$(readlink -f "$LIVE")")"
  local pid; pid="$(gw_pid)"
  say "running:    $GW_UNIT pid $pid"
  if [ "$pid" != 0 ] && [ -r "/proc/$pid/exe" ]; then
    say "  exe md5 $(md5sum < "/proc/$pid/exe" | cut -c1-8)$( [ -e "$LIVE" ] && [ "$(md5sum < "/proc/$pid/exe")" != "$(md5sum < "$LIVE")" ] && echo '  (differs from the unit path: the next restart changes the binary)')"
  fi
  say "releases:   $REL"
  local d; for d in "$REL"/*/; do [ -d "$d" ] && say "  $(basename "$d"): $(identify "$d/teaport-sip" 2>&1)"; done
  say "line:"; idle_check; return 0
}

cmd_preserve() {
  [ -L "$LIVE" ] && { say "$LIVE is already a symlink: nothing to preserve"; return 0; }
  [ -f "$LIVE" ] || die "no binary at $LIVE"
  local md5 dir v
  md5="$(md5sum < "$LIVE" | cut -d' ' -f1)"
  if has_version_flag "$LIVE"; then v="$("$LIVE" --version)"; dir="$REL/${v#teaport-sip }"
  else v="${PRESERVE_NOTE:-pre-stamp build, md5 ${md5:0:8}}"; dir="$REL/prev-${md5:0:8}"; fi
  [ -e "$dir" ] && die "$dir already exists"
  install -Dm755 "$LIVE" "$dir/teaport-sip" || die "copy failed"
  printf '%s\n' "$v" > "$dir/VERSION"; printf '%s\n' "$md5" > "$dir/md5"
  [ "$(md5sum < "$dir/teaport-sip" | cut -d' ' -f1)" = "$md5" ] || die "copy does not match"
  say "preserved $LIVE -> $dir/teaport-sip ($v)"
  say "the unit still runs the plain file; 'switch' turns the path into a symlink"
}

cmd_stage() {
  local src="${1:?usage: stage <built-binary>}" v name dir
  has_version_flag "$src" || die "$src has no --version: not a build of this repo's stamped tree"
  v="$(identify "$src")" || die "$v"
  name="$("$src" --version)"; name="${name#teaport-sip }"
  case "$name" in *-dirty|*-nogit|unknown) die "refusing '$name': build from a clean git checkout of a tag or sha" ;; esac
  dir="$REL/$name"
  [ -e "$dir" ] && die "$dir already exists (releases are never overwritten)"
  install -Dm755 "$src" "$dir/teaport-sip" || die "copy failed"
  printf 'teaport-sip %s\n' "$name" > "$dir/VERSION"
  md5sum < "$dir/teaport-sip" | cut -d' ' -f1 > "$dir/md5"
  say "staged $v -> $dir/teaport-sip"
  say "nothing is live yet; to switch:  $0 switch $name"
}

# Point the unit path at $1 atomically. The running process keeps its inode.
point_at() { ln -sfn "$1" "$LIVE.next" && mv -Tf "$LIVE.next" "$LIVE"; }

cmd_switch() {
  local dry=0
  [ "${1:-}" = --dry-run ] && { dry=1; shift; }
  local name="${1:?usage: switch [--dry-run] <release>   (see: $0 status)}"
  local target="$REL/$name/teaport-sip" prev old_pid new_pid who log

  say "1. target"
  who="$(identify "$target")" || die "$who"
  say "  $target: $who"
  target="$(readlink -e "$target")" || die "cannot resolve $target"

  # The target must accept the config the unit will start it with: a build that
  # refuses it exits at every start (Restart= loops) and the line stays down, and
  # nothing after the restart below would put the old link back.
  say "1b. config"
  local conf out
  conf="$(unit_conf)"
  [ -n "$conf" ] || die "cannot tell the config path from $GW_UNIT's ExecStart (set TEAPORT_SIP_CONF)"
  if has_check_config "$target"; then
    out="$(timeout -k 2 5 "$target" --check-config "$conf" 2>&1)" \
      || { sed 's/^/  | /' <<<"$out"; die "$target refuses $conf: not switching"; }
    if grep -q '^\[config\]' <<<"$out"; then
      grep '^\[config\]' <<<"$out" | sed 's/^/  | /'
      [ "${TEAPORT_SIP_ALLOW_CONFIG_WARNINGS:-0}" = 1 ] \
        || die "$conf has warnings for this build: fix them (or TEAPORT_SIP_ALLOW_CONFIG_WARNINGS=1)"
    fi
    say "  $conf: accepted"
  else
    say "  $conf: not checked (this build predates --check-config)"
  fi

  say "2. unit path"
  if [ -L "$LIVE" ]; then prev="$(readlink "$LIVE")"
  elif [ -f "$LIVE" ]; then
    # First switch: the path is still the plain file. Only go ahead if an
    # identical copy is staged, so there is something to roll back to.
    local md5 d; md5="$(md5sum < "$LIVE" | cut -d' ' -f1)"; prev=""
    for d in "$REL"/*/; do
      [ -s "$d/md5" ] && [ "$(cat "$d/md5")" = "$md5" ] && [ -x "$d/teaport-sip" ] && { prev="${d%/}/teaport-sip"; break; }
    done
    [ -n "$prev" ] || die "$LIVE is a plain file with no copy under $REL: run '$0 preserve' first"
    say "  $LIVE: plain file, preserved as $prev"
  else die "$LIVE does not exist"; fi
  [ -L "$LIVE" ] && say "  $LIVE -> $prev"
  [ "$(readlink -e "$LIVE")" = "$target" ] && say "  (already points at the target; the restart still happens)"

  say "3. line"
  idle_check || die "not switching: wait for the call(s) to end and run this again"

  if [ "$dry" = 1 ]; then say "dry run: stopping before the swap; nothing was changed"; return 0; fi

  say "4. swap"
  point_at "$target" || die "could not replace $LIVE (unchanged)"
  if [ "$(readlink -e "$LIVE")" != "$target" ] || [ ! -x "$LIVE" ]; then
    point_at "$prev"; die "after the swap $LIVE did not resolve to $target: put back -> $prev"
  fi
  say "  $LIVE -> $(readlink "$LIVE")"

  say "5. restart (idle re-checked in the same step)"
  old_pid="$(gw_pid)"
  if ! idle_check; then
    point_at "$prev"; die "a call came in: not restarting, $LIVE put back -> $prev"
  fi
  # shellcheck disable=SC2086  # RESTART is a command line
  $RESTART "$GW_UNIT" || die "restart failed: $LIVE -> $target; see: $JOURNALCTL -u $GW_UNIT -n 50"

  say "6. verify"
  for _ in $(seq 1 60); do new_pid="$(gw_pid)"; [ "$new_pid" != 0 ] && [ "$new_pid" != "$old_pid" ] && break; sleep 0.5; done
  [ "$new_pid" != 0 ] && [ "$new_pid" != "$old_pid" ] || die "no new gateway process after 30 s (unit: $($SYSTEMCTL is-active "$GW_UNIT"))"
  [ "$(md5sum < "/proc/$new_pid/exe" | cut -d' ' -f1)" = "$(md5sum < "$target" | cut -d' ' -f1)" ] \
    || die "pid $new_pid is not running $target"
  say "  pid $new_pid runs $target"
  for _ in $(seq 1 40); do
    log="$($JOURNALCTL -b -u "$GW_UNIT" _PID="$new_pid" -o cat --no-pager 2>/dev/null)"
    grep -qF '[gw] ready.' <<<"$log" && grep -qF '[uds] brain connected' <<<"$log" && break
    sleep 0.5
  done
  grep -oE '\[main\] teaport-sip [^ ]+|\[gw\] ready\.|\[uds\] brain connected|\[reg\] [A-Za-z]+ code=[0-9]+' <<<"$log" \
    | sort -u | sed 's/^/  /'
  grep -qF '[uds] brain connected' <<<"$log" || die "the brain has not connected after 20 s: check $BRAIN_UNIT"
  say "  $($SYSTEMCTL is-active "$GW_UNIT") / $($SYSTEMCTL is-active "$BRAIN_UNIT")"
  say "done. Registration can take a few seconds more: teaport sip status. To go back:"
  say "  $0 switch $(basename "$(dirname "$prev")")"
}

case "${1:-}" in
  status)   shift; cmd_status "$@" ;;
  preserve) shift; cmd_preserve "$@" ;;
  stage)    shift; cmd_stage "$@" ;;
  switch)   shift; cmd_switch "$@" ;;
  *) sed -n '3,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
esac
