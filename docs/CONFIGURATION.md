# Configuration

`teaport-sip <file>` reads `key = value` lines.
[`teaport-sip.conf.sample`](../teaport-sip.conf.sample) lists every key with its default.

- A `#` at the start of a line or after whitespace starts a comment. Inside a value it is
  part of the value, so a password may contain one.
- Booleans are true/false, yes/no, on/off or 1/0, in any case.
- `teaport-sip --check-config <file>` runs every check below and exits without starting.
- `teaport-sip --help` lists the options.

## It fails closed

The gateway exits 78 before it opens a socket when it cannot read the config (missing,
unreadable, a directory), finds no recognised setting in it, or cannot run on it:

- `register = true` without a `registrar_uri`;
- an `id_uri` or `registrar_uri` that is not a `sip:` address (or `tel:`, for `id_uri`),
  or asks for TLS or TCP: the gateway speaks SIP over UDP only;
- a number out of range, or a `register` or `auto_answer` that is not a boolean;
- a missing, empty or over-long `uds_path`;
- a `sip_source_filter`, `sip_source_allow` or `rtp_source` it cannot use.

A bad command line exits 2, and a runtime failure (the port or the brain socket is in use)
exits 1. Unknown keys, and lines that are not `key = value`, are skipped with a warning that
gives the line number but never the line, which might be a mistyped secret. So an older
binary still runs on a newer config when you roll back.

It also warns about a loopback `bind_addr` with a registrar elsewhere, a value in quotes
(they become part of it), a password cut short by a ` #`, a key set twice (the last one
counts), and a `reg_timeout` under 60 s, which it raises to 60.

The built-in defaults (0.0.0.0:5060, auto-answer, no registration) are used only with an
explicit `--defaults`, for testing.

## The brain socket

`uds_path` is an `AF_UNIX` socket. Whoever connects to it hears the calls and speaks on them,
so it is open to the gateway's own user alone (mode 0600), whatever the umask: run the brain
as that user. Put it in a directory that only this user can enter, such as a systemd
`RuntimeDirectory`. At startup the gateway replaces a stale socket, but refuses to start if
the path is a live one or anything that is not a socket.

## The log

Everything goes to stdout and stderr. The gateway's own lines start with a tag such as
`[call]`. What a caller or a registrar wrote (Call-IDs, addresses, reason texts) is printed in
them as printable ASCII of a bounded length, with `?` for the rest; the agent gets the
original. pjsua's entries start with the time, and are printable ASCII too. An entry of
several lines, such as a SIP message, has `| ` before each line after the first.

`log_level` (how much pjsua writes) and `app_log_level` (how much of that is printed) default
to 3. **From 4 up, pjsua writes every SIP message whole**: callers' numbers, the digests of the
trunk login, and any text a caller put in it. Use 4 to look into a problem, then go back.

## Call limits

There is one line, so a call that nobody ends would keep every other caller out. Three
limits end it, in seconds, each switched off with 0:

| key | default | ends |
|---|---|---|
| `ring_timeout` | 180 | a call the brain has not answered by then: refused `480` |
| `media_timeout` | 60 | an answered call that has sent no RTP and no RTCP for this long, or never did |
| `max_call_time` | 7200 | any call this long after its answer |

A caller who is merely silent is safe from `media_timeout`: phones that stop sending audio in
silence still send comfort noise, or RTCP reports about every 5 s. So do not set it under 15.
A call that the caller has put on hold is exempt, and only `max_call_time` bounds it.
The brain sees an ordinary `disconnected`; the log says which limit it was, such as
`[call] <id> hung up: no RTP or RTCP from the caller for 60 s (media_timeout)`. The limits
are checked once a second.

A caller who never ACKs the answer is sent a BYE after 32 s, whatever these say. If that is
not answered either, the line is free after 64 s, or at `media_timeout` if that comes first.

## Echo cancellation

`aec` (on by default) takes the bot's own voice out of the caller's audio before the brain
hears it, with pjmedia's WebRTC canceller. `aec_aggressiveness` trades echo for barge-in: the
aggressive end also removes the caller's voice while the bot is speaking. To compare
settings, `capture_dir` writes each call's audio before and after the canceller. It records
your callers, at about 230 MB an hour: leave it unset in production.

## Source allowlist

With `sip_source_filter = enforce` the gateway accepts SIP requests only from its
allowlist and drops every other one before any other pjsip module sees it
(`src/source_allowlist.h`). A well-formed request it drops gets no response
(nothing reflected to a Via `maddr`), and leaves no transaction, dialog, call slot,
media socket or INVITE-screen memory, and not even a line in pjsua's level-4 message
trace: only a rate-limited `[acl]` line. Packets pjsip cannot use never reach the
filter, from any source, and nothing is sent for them either, but pjsip logs them
itself as it always has: one missing Call-ID, From, To, Via or CSeq is logged whole at
level 1 (From/To/Contact included, whatever `log_level` says), one that does not parse
gets a level-2 line.

**What it is not: authentication.** The filter checks the UDP source address, and UDP
source addresses can be forged. A request forged from a trunk address passes, as it
would without the filter, and its answers go to that address, the trunk, not to the
forger. The one way a forger could have them sent to itself, a top Via `maddr`, is
closed in every mode: the `maddr` of an accepted request is cleared before pjsip
works out where to answer, so every response goes to the packet's source (its
`rport`, else the sent-by port), and the `[acl]` line says so (`...; its Via maddr is
ignored: the responses go to the source`). What a forger can still do blind (start a call whose SDP or Contact names its own
address, say) no filter on source addresses can stop.

The allowlist is matched on the packet's source IP (any port), never on anything the
sender wrote, and is:

- **the registrar's addresses**: everything `registrar_uri` resolves to. With DNS that
  is every address of every `_sip._udp` SRV target, not only the node the gateway is
  registered on, since a call or a BYE can come from any node of the cluster. They are
  learned as the name resolves (on every REGISTER, about once a minute with a
  60 s grant). A failed lookup changes nothing; an address that successful
  lookups stop returning is dropped 24 h after it was last seen. A `registrar_uri`
  with an explicit port or an IP address, or `nameserver = none`, resolves A-only (no
  SRV), so only that host's addresses are ever learned: with `enforce` and no
  `sip_source_allow`, a startup `[acl] WARNING` says so. When the name resolves to its A
  records only after SRV targets were learned (an SRV lookup failing, or DNS failing and
  getaddrinfo() answering), `[acl] WARNING: registrar ... resolved to its A records only`
  names the targets that will age out if it goes on for 24 h.
- **`sip_source_allow`**: addresses or CIDR networks from the conf, for nodes outside
  the registrar's DNS (a provider's call-delivery SBCs, if they differ). Repeatable or
  comma-separated; a name, `/0` or address bits beyond the prefix is a config error.

Neither loopback nor the box's own public address is allowed implicitly. Responses are
never filtered: a response that matches none of our transactions is already dropped by
pjsip without an answer, and filtering responses would put the trunk's registration at
the mercy of the list.

`sip_source_filter`:

| value | requests not on the allowlist | log |
|---|---|---|
| `log` (default) | accepted | one `[acl] <METHOD> from <ip>:<port>: NOT on the allowlist; accepted` line per address and method |
| `enforce` | dropped, nothing sent | one `[acl] <METHOD> from <ip>:<port>: not on the allowlist; dropped, nothing sent` line per address and method |
| `off` | accepted | nothing (only a Via `maddr` is looked at, and cleared) |

In `log` and `enforce` each address and method on the allowlist gets one line too
(`[acl] INVITE from 192.0.2.10:5060: on the allowlist (registrar: core1.example.net)`).
Lines carry the source address, port and method only, never From/To/Contact. They are
budgeted so that one noisy source cannot hide another address's first line: an
address's first line (for a standard SIP method) comes out of a budget of 5 a second
that nothing else draws on; its further lines out of another 5 a second; and an address
not on the allowlist gets lines for at most 3 method names that are not standard SIP
methods, so a scanner that invents a method per request costs 3 lines. The rest, and
every repeat, are counted and summed up a minute later in one `[acl] ...and N more
requests` line that names the busiest addresses and the addresses that had no line of
their own, INVITE senders first. The startup lines state the mode and the
allowlist (`[acl] source filter ...`, `[acl] allowlist: ...`), and `[acl] allowlist
now: ...` shows every change as the registrar's addresses are learned. The default is
`log` because a provider may deliver calls from addresses outside its registrar's DNS, and
`enforce` would drop those without a word: see
[DEPLOY.md](DEPLOY.md#turning-on-the-source-allowlist) for the way to `enforce`.

The list is kept in every mode, `off` included (from where each REGISTER goes): the trunk credentials below are decided by it. So `off` still prints the
list's own lines (`[acl] allowlist now: ...` as the registrar's addresses are learned,
and the A-only `[acl] WARNING`); it never checks, or logs, a request.

## Where call audio comes from

With `rtp_source = sdp` (the default) RTP and RTCP are taken only from the IP address that
the call's SDP names, and sent only there. Packets from any other address are dropped before
anything looks at them (`src/rtp_source.h`). A re-INVITE or UPDATE that moves the media moves
the address with it. The port may differ from the SDP's, and the gateway sends to the one the
far end uses: NATs and SBCs often change it. RTCP may also use the address of an `a=rtcp`
line, if the SDP has one. Like the allowlist, this checks UDP source
addresses, which can be forged.

If the SDP names an address the far end does not send from, the brain hears nothing from the
caller. This happens with a phone behind a NAT that calls the gateway directly and names its
private address, or a provider whose media comes from another node than it announces. The log
says so, at every `log_level`, for the first three such addresses of a call, and gives the
number of dropped packets when it ends:

```
[rtp] call 3c26@192.0.2.10: dropping RTP from 198.51.100.7:4000: not the address in the call's SDP (10.0.0.5). If the caller is not heard, their side sends from another address than it announces: set rtp_source = any
[rtp] call 3c26@192.0.2.10: dropped 512 RTP and RTCP packets in all from addresses not in its SDP
```

If the caller is heard, the line is about somebody else's packets, and nothing needs doing.
`rtp_source = any` takes audio from any address and sends the call's audio to wherever it
comes from. That gets through such NATs, but whoever can reach the media ports during a call
can then take over its audio, so use it only where it is needed, and restrict those ports to
your provider in the firewall if you can.

## Trunk credentials

The gateway answers MD5 and SHA-256 digest challenges. If the registrar offers neither, the
log says `the registrar offers no digest algorithm this gateway supports`, and no digest is
sent.

Left to itself, pjsua puts the account's credentials on the dialog of every incoming call,
so a 401 or 407 to anything the gateway sent inside a call (its BYE, a session-timer
refresh) is answered with the trunk user's digest for whatever realm and nonce the
challenger chose, and the far end of a call is whoever its Contact or Record-Route
names: the caller wrote both. That hands any caller an offline attack on the trunk
password. So the gateway (`src/trunk_auth.h`):

1. clears the credentials from every incoming call's dialog before anything is sent in
   it, so pjsua's own fallback (which answers from the dialog when the application is not
   asked, e.g. after the account is gone at shutdown) has nothing to answer with;
2. decides every challenge but a REGISTER's (which is pjsua's: the
   registration's credentials, to the registrar): it is answered, from the account, only
   when the challenged request went to a trunk address (where the answer goes), the call's
   INVITE came from one, and the realm is the conf's `realm` (any, with `*`). A trunk address is one on the source
   allowlist above, in every `sip_source_filter` mode. Where the challenge came from is
   logged, not checked: it proves nothing over UDP (someone who received our BYE can send
   its 401 from a trunk address, and that is refused because of where the BYE went), an
   off-path forger cannot match a request that went to the trunk, and a provider's SBC
   may answer from another address. Otherwise it is refused, and a refused challenge to
   a BYE ends the call on our side;
3. refuses to send any request but a REGISTER that carries `Authorization` or
   `Proxy-Authorization` to an address that is not a trunk address (the egress guard,
   for a path nobody thought of; `[auth] BLOCKED ...` if it ever fires).

Every decision gets one `[auth]` line, at most 5 a second (the rest are counted and
summed up), with the status, method, realm, the challenge's source and the request's
destination, and never a username, nonce, digest or user part:

```
[auth] 401 to BYE from 203.0.113.9:5060, realm "sbc.example", for a request sent to 203.0.113.9:5060: not answered: the request went to an address that is not the trunk's
[auth] 401 to BYE from 192.0.2.10:5060, realm "trunk.example", for a request sent to 192.0.2.10:5060: answered with the trunk credentials (registrar: core1.example.net)
[auth] 401 to BYE from 192.0.2.99:5060, realm "trunk.example", for a request sent to 192.0.2.10:5060: answered with the trunk credentials (registrar: core1.example.net); the challenge came from an address that is not a trunk address (the request went to one)
```

At shutdown the gateway hangs up the calls in progress and waits up to 3 s for their
BYEs to be answered before it removes the account, so a trunk that challenges one is
still answered. A challenge that arrives later is refused (pjsua answers it from the
call's dialog, which has no credentials), without a line, and that call ends on our
side only.

Since `sip_source_allow` now also decides who may receive the trunk digest, list exact
provider addresses or tight networks there, never a broad cloud range. What remains: the
destination is the next hop. A call that came through the trunk, or whose INVITE was forged
from its address, can name a Contact of the caller's choosing. If the trunk challenges our
BYE to it, the answer goes to the trunk (which has the password anyway), and whether it
travels onward is up to the trunk.

If a trunk challenge is refused, the line names the address to add to `sip_source_allow`
(the request's destination, or where the INVITE came from). See
[DEPLOY.md](DEPLOY.md#checking-the-trunk-credentials).

## Registrar DNS and failover

The registrar is resolved per RFC 3263: `_sip._udp.<host>` SRV records first,
then A. Nameservers come from `/etc/resolv.conf` (systemd-resolved's
`127.0.0.53` stub works), read again before each lookup, unless the conf sets `nameserver = IP[:port], ...`
(IPv4 only: this pjproject build has no IPv6). A DNS failure falls back to
getaddrinfo(), so a name that only `/etc/hosts` knows still resolves. An IP
registrar, a `registrar_uri` with an explicit port, or a host with only A
records resolves through its A records.

PJSIP by itself only moves to the next resolved address when a REGISTER cannot
be *sent*. A node that answers `503`, or times out, gets the same REGISTER again
on the next retry, up to 5 minutes later. With `reg_failover = true` (the
default) the gateway does this instead:

- **Hold-off.** A node that answers 408/480/500/502/503/504 is held off for its
  `Retry-After`, clamped to 60-3600 s (300 s without one), and sorts behind the
  others. Mid-failover, a node that refuses outright (403, ...) is held off too.
- **Next REGISTER.** If another node is not held off, it gets the next REGISTER
  after 1 s, doubling per consecutive failure (1, 2, 4 ... 30 s). If every node
  is held off, the next REGISTER goes out when the first hold-off ends, but no
  sooner than 60 s, doubling per round (60, 120, 240, 300 s). The first failure
  with no `Retry-After` and no other node (a single-address registrar) gets one
  quick retry after 2-10 s, as pjsua does.
- **Nothing sent.** When the registrar name does not resolve (no network yet
  after a boot, a resolver or upstream DNS outage), no REGISTER leaves the box,
  so there is no rate to protect. The gateway retries after 2-10 s, then every
  15-30 s for as long as it lasts, outside the rounds above (but never to a node
  that is still held off). It registers within one interval of DNS coming back,
  plus up to ~14 s when the nameserver had gone silent (the lookup in flight runs
  out its retransmissions first). The resolver caches nothing, and gives a silent
  nameserver another try after 10 s. An error of this machine's own, such as no
  route, counts as nothing sent too. The log says so:
  `[registrar] registrar name did not resolve; next REGISTER in 20 s (no REGISTER was sent)`.
- **Failed authentication** (401/407 after the credentials were sent) never
  moves to another node, because every node checks the same credentials.
- **Refused.** A refusal (403, 404, 429, failed authentication ...) with nothing held
  off is retried after 5 minutes, or its `Retry-After` if that is longer, doubling to an
  hour. So is a `200` that grants no time (`Expires: 0`). Credentials refused with a 401 or
  407 that have never worked since the start are retried hourly from the first refusal, so
  as not to get you banned: after correcting them, restart the gateway.
  This holds with `reg_failover = false` too.
- **Stickiness.** Refreshes stay on the node that accepted the REGISTER until it
  fails. A restart starts from the SRV order again.

REGISTER rate is the constraint. Under a provider that grants a 60 s binding, a
healthy trunk sends about 2.2 REGISTERs a minute (each refresh is a challenge
plus the authenticated retry). Failover adds nothing in steady state, and every
failure path above that reaches a node has a floor that grows while the failure
lasts.
`test/registrar_failover.py` asserts the ceilings (and runs in CI).

A node that answers 503 costs about a second of registration. A node that goes
silent exactly at a refresh costs up to ~30 s: the 32 s REGISTER timeout, since
the binding is refreshed pjsua's default 5 s before it expires. A bigger margin
would multiply the steady REGISTER rate at a 60 s grant.

The log shows what happened. The `[reg]` lines report the state; the others say why:

```
[dns] registrar sbc.example.net -> 3 addresses, in the order REGISTER uses them:
[dns]   1. core1.example.net 192.0.2.10:5060 priority=10 weight=10
[dns]   2. core2.example.net 192.0.2.20:5060 priority=20 weight=10
[dns]   3. core3.example.net 192.0.2.30:5060 priority=30 weight=10
[registrar] REGISTER -> core1.example.net (192.0.2.10:5060)
[reg] unregistered code=503 Service Unavailable
[registrar] 503 Service Unavailable from core1.example.net (192.0.2.10:5060); Retry-After: 120; Warning: 399 core1 "Maintenance"
[registrar] failover: core1.example.net (192.0.2.10:5060) held off for 120 s; next REGISTER in 1 s goes to core2.example.net (192.0.2.20:5060)
[registrar] REGISTER -> core2.example.net (192.0.2.20:5060)
[reg] REGISTERED code=200 OK
[registrar] registered via core2.example.net (192.0.2.20:5060)
```

`REGISTER ->` and `registered via` are logged when the node changes, and
`registered via` again on the first success after a failure. Plain refreshes on
the same node log only pjsua's `[reg] REGISTERED` line.

Behind a NAT, the Contact is rewritten to the public address the registrar saw: if a node
sees another one, pjsua registers the corrected Contact itself. When your public address
changes (a new lease, a second uplink), calls cannot reach you until the next refresh
notices. Use `bind_addr = 0.0.0.0` where the machine's own address can change: a fixed one
that is gone cannot send.

**Rollback without a rebuild:** `nameserver = none` *and* `reg_failover = false`
together give plain PJSIP behaviour: A-record lookup through
getaddrinfo(), and pjsua's own retries (plus the rare ones after a refusal). Either key alone restores only half of
it.
