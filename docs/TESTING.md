# Testing

```bash
ctest --test-dir build --output-on-failure     # the quick ones, about 40 s
```

The rest run from the repository root against `build/teaport-sip` (`-b` names another
binary). None needs a SIP account, touches UDP :5060 or reads your config: each writes its
own and uses its own loopback ports, so different tests can run at the same time.
`run_cli_args.sh`, which `ctest` runs too, refuses to run beside anything on UDP :5060. They need
Python 3.8; those marked † also `python3-numpy` and the `pjsua` that
`scripts/build-pjproject.sh` installs.

| test | what it proves |
|---|---|
| `unit_json.cpp` | The control messages' JSON, malformed input and non-UTF-8 names included |
| `unit_digest.cpp` | PJSIP's MD5 and our SHA-256 digests, against RFC 7616's example |
| `run_cli_args.sh` | A bad command line, config or brain socket is refused, never guessed at |
| `ring_before_answer.py` | 180 until the brain answers; a second caller gets 486 |
| `call_limits.py` | An unanswered, silent or endless call is ended and the next caller gets through; hold, comfort noise and RTCP keep a call up. 40 s |
| `run_direct_call.sh` † | A 440 Hz tone comes back from a real call by IP address |
| `run_asterisk_call.sh` † | The same through a registered extension on Asterisk; needs Docker |
| `run_reconnect.sh` † | The brain is killed mid-call; the next one is told of the call, and hears no stale audio |
| `registrar_failover.py` | Where every REGISTER goes, and how many, against stub DNS and registrars. 3.5 min |
| `agent_protocol.py` | What PROTOCOL.md promises an agent: refused controls, message sizes, playout, marks and clear, streams, a brain that stalls; and that a caller's text cannot forge a log line, nor its DTMF flood the agent |
| `fuzz.py` | Random SDP, SIP headers, RTP and RTCP cannot crash the gateway or keep it from taking a call; `-s SEED -t SECONDS` for longer runs |
| `media_changes.py` | Offers full of media lines and re-INVITE churn cannot abort the gateway; hold, unhold and a moved RTP port keep the audio |
| `rtp_source.py` | Call audio comes only from the address in the call's SDP, and ours goes only there, through re-INVITEs too; `rtp_source = any` |
| `invite_flood.py` | Bursts of INVITEs are refused, and a refused one stays refused; neither bad offers nor one address can use up the budget for new calls |
| `transfer_refused.py` | REFER, Replaces, SUBSCRIBE, NOTIFY and MESSAGE get one 403 and cost no memory |
| `source_allowlist.py` | `enforce` sends a stranger nothing and keeps no trace of the request. 2.5 min |
| `bye_auth.py` | The trunk password's digest goes only to the trunk |
| `systemd_notify.py` | What systemd is told, and that no SIP message is logged by default |
| `deploy_idle_check.sh` | `deploy-gateway.sh` never takes a call for an idle line, whatever the journal says |
| `run_teardown_stress.sh` | Hundreds of calls, each hung up at a random point of the media clock |
| `shutdown_invites.py` | SIGTERM while calls keep arriving |
| `brain_control_race.py` | The brain answers or hangs up a call that is ending |
| `slot_reuse.py`, `control_slot_reuse.py` | A finished call never touches the newer one in its pjsua slot |

Each file's header says what it does step by step, and most say how the gateway failed before
the fix they guard.

## Sanitizers

The races these tests aim at rarely crash a release build. CI runs everything twice, the
second time with pjproject and the gateway under AddressSanitizer:

```bash
EXTRA_CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address" EXTRA_LDFLAGS=-fsanitize=address \
  PREFIX=~/opt/pjproject-2.18-asan SRC_DIR=~/src/pjproject-asan scripts/build-pjproject.sh
PKG_CONFIG_PATH=~/opt/pjproject-2.18-asan/lib/pkgconfig cmake -S . -B build-asan \
  -DCMAKE_CXX_FLAGS="-g -fno-omit-frame-pointer -fsanitize=address" \
  -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address
cmake --build build-asan -j$(nproc)
```

## Test hooks

`TEAPORT_SIP_TEST_*` environment variables hold a race open so that a test hits it every time
([`src/test_hooks.h`](../src/test_hooks.h)). They do nothing unless set, and the gateway logs
each one that is.
