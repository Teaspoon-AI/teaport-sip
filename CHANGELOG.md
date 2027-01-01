# Changelog

## 0.7.1

The first public release.

- Call audio is accepted only from the IP address the call's SDP names, and ours is sent only
  there; before, pjmedia took it from any address and followed it. If a far end sends from
  another address than its SDP names (behind a NAT, say), the log says so: set the new
  `rtp_source = any` to have the old behaviour back.
- One call can no longer hold the line for good. New limits, in seconds, 0 for none:
  `ring_timeout` (180) refuses a call that is not answered, `media_timeout` (60) hangs up one
  from which no RTP or RTCP arrives, except on hold, and `max_call_time` (7200) any call.
- `log_level` and `app_log_level` default to 3. From 4 up, whole SIP messages go to the log,
  with callers' numbers and login digests.
- Text that a caller or a registrar chose is logged as printable ASCII, and cannot start a log
  line of its own: in pjsua's entries of several lines, those after the first start with `| `.
  The agent still gets it unchanged.
- `deploy-gateway.sh` counts only the gateway's own whole log lines when it checks that no call
  is up, and takes the line for busy when it cannot see the gateway's sockets.
- An authentication challenge inside a call is answered only if the call's INVITE came from a
  trunk address, besides the request going to one. If your provider delivers calls from
  addresses outside its registrar's DNS and challenges a BYE, list them in `sip_source_allow`;
  the `[auth]` line names the address.
- Responses go to the address a request came from, whatever its Via `maddr` says, in every
  `sip_source_filter` mode and not only in `enforce`.
- INVITEs with a bad offer or a body that is not SDP no longer count against the limit of 16
  new calls a second, and one IP address gets at most 8 of them (fewer if they offer two
  streams, or no SDP).
- DTMF digits that come faster than anyone dials (40 at once, then 10 a second) are dropped
  and counted.
- New error `call_failed` tells the agent that its `call.answer` or `call.hangup` was tried and
  failed; before, only the log said so.
- The brain socket is open to the gateway's own user only (mode 0600), whatever the umask. An
  agent that reached it through the group must now run as that user.

## 0.7.0

The first version.

- Answers inbound SIP calls over UDP, one at a time, and bridges them to an agent as 16 kHz
  PCM over a UNIX socket (protocol 1).
- WebRTC echo cancellation on every call.
- Registration with RFC 3263 SRV failover and MD5 or SHA-256 digest authentication. It
  recovers by itself from refusals, network changes and a boot without a network.
- Agents can send audio faster than it plays, clear it, and be told when it has been heard.
- An agent that reconnects mid-call is told of the call in progress.
- Refuses floods, transfers, subscriptions and messages; optional source allowlist; the trunk
  credentials are only ever offered to the trunk.
