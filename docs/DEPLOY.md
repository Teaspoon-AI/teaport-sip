# Running the gateway as a service

A restart takes the line down for a few seconds, and drops a call in progress. This page is
about doing that rarely, on purpose, and with a way back.

## A systemd unit

teaport's installer writes its own unit. For any other agent, start from this one:

```ini
[Unit]
Description=teaport-sip gateway
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
User=teaport
RuntimeDirectory=teaport
RuntimeDirectoryMode=0750
ExecStart=/opt/teaport-sip/current/teaport-sip /etc/teaport/teaport-sip.conf
Restart=always
RestartSec=15
RestartPreventExitStatus=2 78
WatchdogSec=120

[Install]
WantedBy=multi-user.target
```

- Set `uds_path = /run/teaport/teaport-sip.sock`, and run your agent as the same user. The
  gateway reports ready once that socket accepts connections, so an agent ordered
  `After=teaport-sip.service` can connect at once.
- `systemctl status` shows whether the line is registered. The unit is active either way.
- Exit status 78 is a config the gateway cannot run on, and 2 a bad command line: a restart
  would not help.
- With `WatchdogSec`, systemd restarts a gateway whose SIP thread hangs. Keep it at 120 or
  more: with every nameserver silent, name lookups hold that thread for about a minute.
- The config holds the trunk password: `chmod 600`, owned by the service's user.
- Leave `log_level` and `app_log_level` at 3, the default. From 4 up, whole SIP messages go to
  the journal, with callers' numbers and login digests
  ([more](CONFIGURATION.md#the-log)). Callers' numbers are logged at every level, one
  `[call] incoming` line per call, so set the journal's retention accordingly.
- Whatever file `ExecStart` names is what the next restart runs, and that restart may not be
  yours. Never build in place.

## Upgrading

1. Build a tag in a fresh checkout. `teaport-sip --version` prints `git describe`; do not
   deploy a stamp that ends in `-dirty` or `-nogit`.
2. Check it: `teaport-sip --check-config <your config>`, and
   `bash test/run_teardown_stress.sh -n 300 -m mixed`, which uses a throwaway port and is
   safe beside a running gateway.
3. Put it next to the old binary, wait until no call is up, switch, and restart.
4. Place a call. Interrupt the bot, hang up, and check that the service's PID has not
   changed.

`scripts/deploy-gateway.sh` does this with a releases directory and a symlink:

```bash
scripts/deploy-gateway.sh status               # what runs, and whether a call is up
scripts/deploy-gateway.sh preserve             # once: keep the current binary to go back to
scripts/deploy-gateway.sh stage build/teaport-sip
scripts/deploy-gateway.sh switch --dry-run v0.7.0
scripts/deploy-gateway.sh switch v0.7.0
```

`switch` refuses to run unless the target identifies itself and accepts the unit's config,
there is something to roll back to, and the line is idle. It checks for calls again in the
same step as the restart, then verifies that the new process runs the new binary. **Rolling
back is the same command** with the old release's name.

Its paths default to teaport's: `TEAPORT_SIP_LIVE` is the path `ExecStart` runs,
`TEAPORT_SIP_RELEASES` the releases directory, `TEAPORT_SIP_UNIT` the unit. The idle check
reads the journal and the gateway's open sockets, so it needs `ss` and a user who may see both;
when it cannot tell, it takes the line for busy.

An older binary skips config keys it does not know, with a warning. `switch` refuses a
target that warns; `TEAPORT_SIP_ALLOW_CONFIG_WARNINGS=1` accepts it.

## Turning on the source allowlist

With `sip_source_filter = enforce` the gateway drops every SIP request that does not come
from your trunk ([how it decides](CONFIGURATION.md#source-allowlist)). A dropped INVITE gets
no answer at all, so if your provider delivers calls from an address the gateway has not
learned, you lose calls silently. Hence the default, `log`, and this order:

**1. Run in `log` mode.** Within seconds of the first REGISTER, the log must show the
registrar's addresses:

```
[acl] allowlist now: 192.0.2.10 (registrar: core1.example.net), 192.0.2.20 (registrar: core2.example.net)
```

If it does not, the registrar's name is not resolving. Stop there.

**2. Learn from real calls.** Take several, some hung up by the caller, and read the lines:

```bash
journalctl -u teaport-sip | grep -F '[acl]'
```

- `INVITE from 192.0.2.10:5060: on the allowlist` is what you want for every INVITE, ACK,
  BYE, CANCEL and OPTIONS from your provider.
- `NOT on the allowlist; accepted` is what `enforce` would drop. If it matches the time of a
  real call, check that the address is your provider's, and add it to `sip_source_allow`.
  Otherwise it is a scanner.
- `...and N more requests` sums up the lines over the rate limit. Check the addresses it
  says had no line of their own.
- `WARNING: registrar ... resolved to its A records only` means SRV lookups are failing.
  Find out why first.

**3. Enforce.** Set `sip_source_filter = enforce`, run `--check-config`, and restart while the
line is idle. Place a call that you hang up and one that the bot does. No `dropped` line may
name your provider; if one does, go back to `log` and add the address.

## Checking the trunk credentials

The gateway answers an authentication challenge inside a call only if the call came from a
trunk address and the challenged request went to one ([why](CONFIGURATION.md#trunk-credentials)). To see whether your
provider ever sends one, let the bot hang up a call, and look:

```bash
journalctl -u teaport-sip | grep -F '[auth]'
```

- Only the startup line: it does not. Nothing to do.
- `answered with the trunk credentials`: it does, and it works.
- `not answered: the request went to an address that is not the trunk's`, naming your
  provider's address: add that address to `sip_source_allow`. The same for
  `not answered: the call's INVITE came from ..., which is not a trunk address`.
- The same with a stranger's address: someone tried to collect your password's digest, and
  got nothing. Move to `enforce`.
- `not answered: the realm is not the conf's realm`: set `realm` to the provider's, or `*`.
- `BLOCKED`: a bug. Please [report it](../SECURITY.md).

List exact addresses or tight networks in `sip_source_allow`, never a broad cloud range:
whoever is on that list may be sent the digest.
