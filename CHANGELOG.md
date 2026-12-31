# Changelog

## 0.7.1 - unreleased

- `log_level` and `app_log_level` default to 3. From 4 up, whole SIP messages go to the log,
  with callers' numbers and login digests.
- Text that a caller or a registrar chose is logged as printable ASCII of a bounded length.
  The agent still gets it unchanged.
- `deploy-gateway.sh` counts only the gateway's own whole log lines when it checks that no call
  is up, and takes the line for busy when it cannot see the gateway's sockets.
- An authentication challenge inside a call is answered only if the call's INVITE came from a
  trunk address, besides the request going to one. If your provider delivers calls from
  addresses outside its registrar's DNS and challenges a BYE, list them in `sip_source_allow`;
  the `[auth]` line names the address.
- Responses go to the address a request came from, whatever its Via `maddr` says, in every
  `sip_source_filter` mode and not only in `enforce`.
- The brain socket is open to the gateway's own user only (mode 0600), whatever the umask. An
  agent that reached it through the group must now run as that user.

## 0.7.0

The first public release.

- Answers inbound SIP calls over UDP, one at a time, and bridges them to an agent as 16 kHz
  PCM over a UNIX socket (protocol 1).
- WebRTC echo cancellation on every call.
- Registration with RFC 3263 SRV failover and MD5 or SHA-256 digest authentication. It
  recovers by itself from refusals, network changes and a boot without a network.
- Agents can send audio faster than it plays, clear it, and be told when it has been heard.
- An agent that reconnects mid-call is told of the call in progress.
- Refuses floods, transfers, subscriptions and messages; optional source allowlist; the trunk
  credentials are only ever offered to the trunk.
