#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# run_cli_args.sh [-b BINARY] - the gateway fails closed on its command line and config.
# Every case must end with the expected exit status (0 ok, 2 usage,
# 78 config), within 5 s, and without the gateway ever starting: no "[gw]" line. An
# older build read an unknown option or an unreadable path as "no config" and started
# a live, call-answering gateway on 0.0.0.0:5060 with the built-in defaults.
#
# Nothing here should bind a socket. As a guard against a regression that does, it
# refuses to run where something already listens on UDP :5060 (a live gateway).
set -u
repo="$(cd "$(dirname "$0")/.." && pwd)"
bin="$repo/build/teaport-sip"
while getopts "b:" o; do
  case "$o" in
    b) bin="$OPTARG" ;;
    *) echo "usage: $0 [-b BINARY]" >&2; exit 2 ;;
  esac
done
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
[ -x "$bin" ] || { echo "no gateway binary at $bin" >&2; exit 2; }

# UDP :5060 bound by anyone? ss where it exists, else /proc (port 5060 = 0x13C4).
udp5060_bound() {
  if command -v ss >/dev/null 2>&1; then
    ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE '[:.]5060$'
  else
    awk 'FNR > 1 {print $2}' /proc/net/udp /proc/net/udp6 2>/dev/null | grep -qE ':13C4$'
  fi
}
if udp5060_bound; then
  echo "refusing to run: something listens on UDP :5060 here (a live gateway?)" >&2
  exit 2
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/tsip-cli.XXXXXX")"
trap 'chmod -R u+rwx "$work" 2>/dev/null; rm -rf "$work"' EXIT
pass=0; fail=0; last=""

# check NAME EXPECTED_RC PATTERN [ARGS...]: run the binary (in an empty directory, so
# no ./teaport-sip.conf is picked up), expect that exit status and PATTERN (ERE) in its
# combined output. A non-zero case, and --check-config, must not start the gateway.
check() {
  local name="$1" want="$2" pat="$3"; shift 3
  local out="$work/$name.out" rc
  (cd "$work/empty" && timeout -k 2 5 "$bin" "$@") >"$out" 2>&1
  rc=$?
  last="$out"
  local why=""
  [ "$rc" = "$want" ] || why="exit $rc, expected $want"
  [ -z "$why" ] && ! grep -qE -- "$pat" "$out" && why="output lacks /$pat/"
  [ -z "$why" ] && [ "$want" != 0 ] && grep -q '^\[gw\]' "$out" && why="the gateway started"
  report "$name" "$why"
}
# absent NAME PATTERN: the previous check's output must NOT contain PATTERN (fixed string).
absent() {
  local why=""
  grep -qF -- "$2" "$last" && why="output contains '$2'"
  report "$1" "$why"
}
report() {
  if [ -z "$2" ]; then
    pass=$((pass + 1)); printf '  ok    %s\n' "$1"
  else
    fail=$((fail + 1)); printf '  FAIL  %s: %s\n' "$1" "$2"
    sed 's/^/        | /' "$last" | head -8
  fi
}

mkdir -p "$work/empty" "$work/adir"
u="$work/gw.sock"
good="$work/good.conf"          # parses and validates; only ever used where it must not start
printf 'sip_port = 5099\nregister = false\nuds_path = %s\n' "$u" >"$good"
printf 'register = true\nsip_port = 5099\nuds_path = %s\n' "$u" >"$work/noregistrar.conf"
printf 'sip_port = abc\nuds_path = %s\n' "$u" >"$work/badport.conf"
printf 'sip_port = 5060abc\nuds_path = %s\n' "$u" >"$work/trailport.conf"
printf 'sip_port = 70000\nuds_path = %s\n' "$u" >"$work/bigport.conf"
printf 'bind_addr=0.0.0.0\n' >"$work/truncated.conf"         # a wizard conf cut to its first line
printf 'password=secret-only\nsip_port = 5099\n' >"$work/nosock.conf"
printf 'sip_port = 5099\nuds_path =\n' >"$work/nouds.conf"
printf 'sip_port = 5099\nuds_path = /tmp/%0120d.sock\n' 0 >"$work/longuds.conf"
printf 'register = y\nregistrar_uri = sip:example.invalid\nuds_path = %s\n' "$u" >"$work/regbool.conf"
printf 'auto_answer = sometimes\nuds_path = %s\n' "$u" >"$work/aabool.conf"
: >"$work/empty.conf"
printf '# nothing but comments\n\n   # and blank lines\n' >"$work/comments.conf"
printf 'sip_port: 5060\nuds_path: /tmp/x.sock\n' >"$work/yaml.conf"
printf 'no_such_key = 1\nthis line has no equals sign\nsip_port = 0\nuds_path = %s\n' "$u" >"$work/warnings.conf"
printf 'password: hunter2secret\nc2VjcmV0c2VjcmV0c2VjcmV0 = x\nsip_port = 0\nuds_path = %s\n' "$u" >"$work/leak.conf"
printf '\xEF\xBB\xBFregister = true\nsip_port = 0\nuds_path = %s\n' "$u" >"$work/bom.conf"
# the source allowlist's keys
acl() { printf 'sip_port = 5099\nregister = false\nuds_path = %s\n%s\n' "$u" "$2" >"$work/acl-$1.conf"; }
acl mode       'sip_source_filter = block'
acl name       'sip_source_allow = sbc.example.net'
acl hostbits   'sip_source_allow = 192.0.2.1/24'
acl zero       'sip_source_allow = 0.0.0.0/0'
acl bigprefix  'sip_source_allow = 192.0.2.0/33'
acl badprefix  'sip_source_allow = 192.0.2.0/x'
acl mapped     'sip_source_allow = ::ffff:192.0.2.7'
acl second     'sip_source_allow = 192.0.2.7, 198.51.100.0/24 garbage'
acl nothing    'sip_source_filter = enforce'
acl rtp-bad    'rtp_source = learn'
acl rtp-good   'rtp_source = ANY'
acl zeros      'sip_source_allow = 192.0.2.7/0032, 198.51.100.0/024'
acl good       "$(printf 'sip_source_filter = ENFORCE\nsip_source_allow = 192.0.2.7, 198.51.100.0/24\nsip_source_allow = 2001:db8::/32 203.0.113.9')"
printf 'sip_port = 5099\nregister = true\nregistrar_uri = sip:example.invalid\nuds_path = %s\nsip_source_filter = enforce\n' "$u" >"$work/acl-registrar.conf"
cp "$work/badport.conf" "$work/-dash.conf"
cp "$good" "$work/unreadable.conf"; chmod 000 "$work/unreadable.conf"

echo "teaport-sip command line and config ($("$bin" --version 2>/dev/null || echo '?'))"
# options
check version        0  '^teaport-sip '                 --version
check version-short  0  '^teaport-sip '                 -V
check help           0  'usage: teaport-sip'            --help
check help-short     0  'usage: teaport-sip'            -h
check unknown-option 2  "unknown option '--bogus'"      --bogus
check typo-option    2  "unknown option '--verison'"    --verison
check option-first   2  "unknown option '-x'"           -x "$good"
check lone-dash      2  "unknown option '-'"            -
check empty-arg      2  'empty config path'             ""
check two-configs    2  'more than one config file'     "$good" "$good"
check defaults-path  2  '--defaults takes no config'    --defaults "$good"
check check-no-path  2  '--check-config needs a config path' --check-config
check dash-dash      78 'sip_port is not a number'      -- "$work/-dash.conf"
# the file
check no-args        78 'no config file given'
check missing-file   78 'cannot read config .*No such file'   "$work/nope.conf"
check directory      78 'not a regular file'            "$work/adir"
if [ "$(id -u)" != 0 ]; then
  check unreadable   78 'cannot read config .*Permission denied' "$work/unreadable.conf"
else
  echo "  skip  unreadable (running as root)"
fi
check empty-file     78 'no recognised settings'        "$work/empty.conf"
check truncated      78 'no uds_path'                   "$work/truncated.conf"
check no-uds-path    78 'no uds_path'                   "$work/nosock.conf"
check binary-as-conf 78 'NUL bytes: not a text config'  "$bin"
check comments-only  78 'no recognised settings'        "$work/comments.conf"
check yaml-style     78 'no recognised settings'        "$work/yaml.conf"
# the values
check no-registrar   78 'register = true needs registrar_uri' "$work/noregistrar.conf"
check bad-port       78 'sip_port is not a number'      "$work/badport.conf"
check trailing-port  78 'sip_port is not a number'      "$work/trailport.conf"
check big-port       78 'sip_port must be 1..65535'     "$work/bigport.conf"
check empty-uds      78 'uds_path is empty'             "$work/nouds.conf"
check long-uds       78 'uds_path is longer than 107'   "$work/longuds.conf"
check register-bool  78 'register = "y" is not a boolean'   "$work/regbool.conf"
check answer-bool    78 'auto_answer = "sometimes" is not a boolean' "$work/aabool.conf"
check bom            78 'sip_port must be 1..65535'     "$work/bom.conf"
absent bom-register-read 'unknown key'
# warnings: named with the line, and nothing secret echoed
check warn-unknown   78 'warnings.conf:1: unknown key "no_such_key", ignored' "$work/warnings.conf"
check warn-malformed 78 'warnings.conf:2: not "key = value", skipped \(line not shown\)' "$work/warnings.conf"
check leak-malformed 78 'leak.conf:1: not "key = value", skipped \(line not shown\)' "$work/leak.conf"
absent no-secret-echo 'hunter2secret'
check leak-key       78 'leak.conf:2: unknown key \(not shown\), ignored' "$work/leak.conf"
absent no-key-echo   'c2VjcmV0'
# numbers are whole numbers in range, and a '#' inside a value is part of it
num() { printf 'sip_port = 5099\nregister = false\nuds_path = %s\n%s\n' "$u" "$2" >"$work/num-$1.conf"; }
num suffix 'reg_timeout = 5m'; num negative 'aec_tail_ms = -1'; num level 'log_level = 9'
num limits "$(printf 'ring_timeout = 0\nmedia_timeout = 0\nmax_call_time = 0')"
num ring 'ring_timeout = -1'; num media 'media_timeout = 60s'; num maxcall 'max_call_time = 100000'
num comment 'reg_timeout = 60   # seconds'; num hash 'sip_source_filter = off#x'
check num-suffix     78 'reg_timeout must be a number in 1\.\.86400 \(got "5m"\)' --check-config "$work/num-suffix.conf"
check num-negative   78 'aec_tail_ms must be a number'  --check-config "$work/num-negative.conf"
check num-level      78 'log_level must be a number in 0\.\.6' --check-config "$work/num-level.conf"
check num-limits     0  'OK \(--check-config: not starting\)' --check-config "$work/num-limits.conf"
absent num-limits-known 'unknown key'
check num-ring       78 'ring_timeout must be a number in 0\.\.86400' --check-config "$work/num-ring.conf"
check num-media      78 'media_timeout must be a number in 0\.\.86400' --check-config "$work/num-media.conf"
check num-maxcall    78 'max_call_time must be a number in 0\.\.86400' --check-config "$work/num-maxcall.conf"
check num-comment    0  'OK \(--check-config: not starting\)' --check-config "$work/num-comment.conf"
check hash-in-value  78 'sip_source_filter = "off#x" is not one of' --check-config "$work/num-hash.conf"
# registration that could never work is refused, or at least said
reg() { printf 'sip_port = 5099\nregister = true\nuds_path = %s\n%s\n' "$u" "$2" >"$work/reg-$1.conf"; }
reg tcp      'registrar_uri = sip:example.invalid;transport=tcp'
reg udp      'registrar_uri = sip:example.invalid:5070;transport=UDP'
reg sips     'registrar_uri = sips:example.invalid'
reg bare     'registrar_uri = example.invalid'
reg id       "$(printf 'registrar_uri = sip:example.invalid\nid_uri = 100@example.invalid')"
reg named    "$(printf 'registrar_uri = sip:example.invalid\nid_uri = "Front desk" <sip:100@example.invalid>')"
reg loop     "$(printf 'registrar_uri = sip:192.0.2.1\nbind_addr = 127.0.0.1')"
reg spaced   'registrar_uri = sip:example.invalid ; transport=tcp'
reg tel      "$(printf 'registrar_uri = sip:example.invalid\nid_uri = tel:+15550100')"
reg leak     'registrar_uri = bob:hunter2@example.invalid'
reg quotedlt "$(printf 'registrar_uri = sip:example.invalid\nid_uri = "a <b" <sip:100@example.invalid>')"
reg hashes   "$(printf 'registrar_uri = sip:example.invalid\npassword = abc ##def')"
reg unknown  "$(printf 'registrar_uri = sip:example.invalid\nnosuch = 1\nnosuch = 2')"
reg looplocal "$(printf 'registrar_uri = sip:127.0.0.1:5061\nbind_addr = 127.0.0.1')"
reg loopname "$(printf 'registrar_uri = sip:example.invalid\nbind_addr = 127.0.0.1')"
reg warn     "$(printf 'registrar_uri = sip:example.invalid\nreg_timeout = 1\nusername = "bob"\nusername = bob\npassword = hunter2 #secret')"
reg comment  "$(printf 'registrar_uri = sip:example.invalid\npassword = a#b   # the trunk')"
check reg-tcp        78 'registrar_uri asks for another transport than UDP' --check-config "$work/reg-tcp.conf"
check reg-udp        0  'OK' --check-config "$work/reg-udp.conf"
check reg-sips       78 'registrar_uri is a sips: address' --check-config "$work/reg-sips.conf"
check reg-bare       78 'registrar_uri must be a SIP address' --check-config "$work/reg-bare.conf"
check reg-id         78 'id_uri must be a SIP address' --check-config "$work/reg-id.conf"
check reg-named      0  'OK' --check-config "$work/reg-named.conf"
check reg-loop       0  'bind_addr = 127.0.0.1 reaches this machine only: use 0.0.0.0' --check-config "$work/reg-loop.conf"
check reg-spaced     78 'registrar_uri asks for another transport than UDP' --check-config "$work/reg-spaced.conf"
check reg-tel        0  'OK' --check-config "$work/reg-tel.conf"
check reg-leak       78 'registrar_uri must be a SIP address' --check-config "$work/reg-leak.conf"
absent reg-no-leak   'hunter2'
check reg-quotedlt   0  'OK' --check-config "$work/reg-quotedlt.conf"
check reg-hashes     0  "the password ends before the ' #'" --check-config "$work/reg-hashes.conf"
check reg-unknown    0  'OK' --check-config "$work/reg-unknown.conf"
absent reg-unknown-once 'is set again'
check reg-looplocal  0  'OK' --check-config "$work/reg-looplocal.conf"
absent reg-local-quiet 'reaches this machine only'
check reg-loopname   0  'bind_addr = 127.0.0.1 reaches this machine only: use 0.0.0.0' --check-config "$work/reg-loopname.conf"
check reg-timeout    0  'reg_timeout = 1 would keep the registrar busy; using 60' --check-config "$work/reg-warn.conf"
check reg-quotes     0  'reg-warn.conf:6: the quotes are taken as part of the value' --check-config "$work/reg-warn.conf"
check reg-twice      0  'reg-warn.conf:7: username is set again' --check-config "$work/reg-warn.conf"
check reg-hash       0  "reg-warn.conf:8: the password ends before the ' #'" --check-config "$work/reg-warn.conf"
absent reg-no-secret 'hunter2'
absent reg-no-tail   'secret'
check reg-comment    0  'OK' --check-config "$work/reg-comment.conf"
absent reg-comment-quiet 'the password ends'
# the source allowlist: a bad value is an error, never a guess
check acl-mode       78 'sip_source_filter = "block" is not one of enforce, log, off' --check-config "$work/acl-mode.conf"
check acl-name       78 'sip_source_allow entry "sbc.example.net" is not an IP address' --check-config "$work/acl-name.conf"
check acl-hostbits   78 'entry "192.0.2.1/24" has address bits set beyond its /24 prefix \(the network is 192.0.2.0/24' --check-config "$work/acl-hostbits.conf"
check acl-zero       78 'entry "0.0.0.0/0" allows every address' --check-config "$work/acl-zero.conf"
check acl-bigprefix  78 'entry "192.0.2.0/33" has a prefix length over 32' --check-config "$work/acl-bigprefix.conf"
check acl-badprefix  78 'entry "192.0.2.0/x" has a prefix length that is not a number' --check-config "$work/acl-badprefix.conf"
check acl-mapped     78 'entry "::ffff:192.0.2.7" is an IPv4-mapped IPv6 address' --check-config "$work/acl-mapped.conf"
check acl-second     78 'entry "garbage" is not an IP address' --check-config "$work/acl-second.conf"
check acl-nothing    78 'enforce with register = false and no sip_source_allow would drop every SIP request' --check-config "$work/acl-nothing.conf"
check acl-good       0  'OK \(--check-config: not starting\)' --check-config "$work/acl-good.conf"
absent acl-good-no-warning '[config]'
check acl-zeros      0  'OK \(--check-config: not starting\)' --check-config "$work/acl-zeros.conf"
check acl-registrar  0  'OK \(--check-config: not starting\)' --check-config "$work/acl-registrar.conf"
check rtp-source     78 'rtp_source = "learn" is not one of sdp, any' --check-config "$work/acl-rtp-bad.conf"
check rtp-source-any 0  'OK' --check-config "$work/acl-rtp-good.conf"
check acl-not-start  78 'sip_source_filter = "block" is not one of' "$work/acl-mode.conf"
# --check-config: validates, never starts
check check-good     0  'OK \(--check-config: not starting\)' --check-config "$good"
absent check-good-no-start '[gw]'
check check-bad      78 'sip_port is not a number'      --check-config "$work/badport.conf"
check check-empty    78 'no recognised settings'        --check-config "$work/empty.conf"

# The brain socket. These start the gateway (on :5099), which must give up with status 1,
# cleanly, and leave alone whatever is not its own stale socket.
socket_case() {  # NAME PATTERN UDS_PATH
  local out="$work/$1.out" rc why=""
  printf 'sip_port = 5099\nbind_addr = 127.0.0.1\nregister = false\nuds_path = %s\n' "$3" >"$work/$1.conf"
  timeout -k 2 20 "$bin" "$work/$1.conf" >"$out" 2>&1; rc=$?
  [ "$rc" = 1 ] || why="exit $rc, expected 1"
  [ -z "$why" ] && ! grep -qE -- "$2" "$out" && why="output lacks /$2/"
  [ -z "$why" ] && grep -q 'Sanitizer' "$out" && why="sanitizer report"
  report "$1" "$why"
}
socket_case uds-no-directory 'bind\(.*\) failed: No such file'  "$work/nowhere/brain.sock"
echo precious >"$work/file"
socket_case uds-regular-file 'exists and is not a socket'       "$work/file"
[ "$(cat "$work/file" 2>/dev/null)" = precious ]; report uds-file-kept "$([ $? = 0 ] || echo 'the file was removed')"

serve='import socket,sys,time
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.bind(sys.argv[1]); s.listen(1)
print("up", flush=True); time.sleep(float(sys.argv[2]))'
python3 -c "$serve" "$work/live.sock" 60 >"$work/live.up" & live=$!
for _ in $(seq 50); do [ -s "$work/live.up" ] && break; sleep 0.1; done
socket_case uds-in-use 'is in use by another process'           "$work/live.sock"
kill "$live"; wait "$live" 2>/dev/null
# live.sock is now a stale socket: the gateway replaces it, and no other user may connect,
# the group's included, whatever the umask. The second round finds the first one's socket gone.
printf 'sip_port = 5099\nbind_addr = 127.0.0.1\nregister = false\nuds_path = %s\n' "$work/live.sock" >"$work/stale.conf"
for mask in 000 002; do
(umask "$mask"; exec "$bin" "$work/stale.conf") >"$work/stale.out" 2>&1 & gw=$!
for _ in $(seq 100); do grep -q 'listening on' "$work/stale.out" && break; sleep 0.1; done
why=""
grep -q 'listening on' "$work/stale.out" || why="the gateway did not start"
mode="$(stat -c %a "$work/live.sock" 2>/dev/null)"
[ -n "$why" ] || [ "$mode" = 600 ] || why="socket mode $mode, expected 600 under umask $mask"
kill "$gw" 2>/dev/null; wait "$gw"; rc=$?
[ -n "$why" ] || [ "$rc" = 0 ] || why="exit $rc on SIGTERM"
last="$work/stale.out"; report "uds-owner-only-umask-$mask" "$why"
done

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
