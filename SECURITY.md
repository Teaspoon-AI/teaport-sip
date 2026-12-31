# Security

teaport-sip listens on a port that strangers can reach, so reports are taken seriously.

**Please do not open a public issue.** Use
[Report a vulnerability](https://github.com/Teaspoon-AI/teaport-sip/security/advisories/new).
Tell us the version, the config with secrets removed, and what to send to reproduce it.
Fixes are made to the latest release.

In scope, for example: crashing the gateway or exhausting its memory from the network,
obtaining the trunk credentials or their digest, making it place a call, or reaching the
brain's socket as another user.

Known limits, not vulnerabilities in themselves:

- SIP and RTP are unencrypted: there is no TLS or SRTP yet.
- `sip_source_filter = enforce` checks UDP source addresses, which can be forged. It reduces
  exposure; it is not authentication.
- Call audio is accepted only from the IP address the call's SDP names, which can be forged
  too. `rtp_source = any` accepts it from anyone.
- There is one line, and anyone who can call can keep it busy: for up to `max_call_time`, or
  by calling again and again. The limit on new calls from one address does not stop many
  addresses, or forged ones. `sip_source_filter = enforce` turns away all but the trunk's.
- The default `sip_source_filter` is `log`, which accepts requests from anyone. See
  [turning on the allowlist](docs/DEPLOY.md#turning-on-the-source-allowlist).
- Requests inside a call (its BYE, a refresh) go where the caller's Contact and Record-Route
  say, as SIP requires. If that matters on your network, firewall the host's outbound UDP.
