# Changelog

## 0.7.1 - unreleased

- One call can no longer hold the line for good. New limits, in seconds, 0 for none:
  `ring_timeout` (180) refuses a call that is not answered, `media_timeout` (60) hangs up one
  from which no RTP or RTCP arrives, except on hold, and `max_call_time` (7200) any call.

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
