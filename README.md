# teaport-sip

[![CI](https://github.com/Teaspoon-AI/teaport-sip/actions/workflows/ci.yml/badge.svg)](https://github.com/Teaspoon-AI/teaport-sip/actions/workflows/ci.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)

**Give a voice agent a phone number.** teaport-sip answers SIP calls and hands your program
plain audio over a UNIX socket. It deals with SIP, RTP, codecs, jitter, echo and trunk
outages; you read and write 16 kHz PCM.

```mermaid
flowchart LR
    caller([Caller]) <-->|SIP / RTP| gw[teaport-sip]
    gw <-->|"PCM + JSON<br/>UNIX socket"| brain[Your voice agent]
```

A complete agent that answers and echoes the caller
([`examples/echo_brain.py`](examples/echo_brain.py)):

```python
gateway = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
gateway.connect("/tmp/teaport-sip.sock")

while frame := gateway.recv(2048):
    kind, payload = frame[0], frame[1:]
    if kind == CONTROL:
        event = json.loads(payload)
        if event["type"] == "call.incoming":
            answer = {"type": "call.answer", "call_id": event["call_id"]}
            gateway.send(bytes([CONTROL]) + json.dumps(answer).encode())
    elif kind == AUDIO_IN:
        stream, pcm = payload[:4], payload[4:]
        gateway.send(bytes([AUDIO_OUT]) + stream + pcm)  # your voice agent goes here
```

## What it does

- **Barge-in that works.** A WebRTC echo canceller on every call keeps the bot from hearing,
  and interrupting, itself.
- **Interruptible speech.** Send audio as fast as you make it, drop what is left when the
  caller cuts in, and be told when a sentence has been heard.
- **Survives your restarts.** Restart the agent in the middle of a call: the caller stays
  on the line, and the new process is told about the call it has joined.
- **Survives your provider's outages.** Registers with a SIP provider, and fails over
  across its SRV nodes without hammering them.
- **Built for a hostile port.** Refuses transfers, subscriptions and floods before they cost
  anything, can accept SIP only from your trunk's addresses, and never offers the trunk
  password to anyone else.
- **One small binary.** C++17 on [PJSIP](https://www.pjsip.org) 2.18. Linux, x86-64 and arm64.

It carries **one inbound call at a time**, over UDP. It does not place calls, and does not
speak TLS, SRTP or IPv6 yet.

## Quick start

On Ubuntu 22.04 or 24.04. The first step installs the build tools (with `sudo apt-get`) and
builds PJSIP into `~/opt`, once, and takes a few
minutes:

```bash
JOBS=$(nproc) scripts/build-pjproject.sh
PKG_CONFIG_PATH=~/opt/pjproject-2.18/lib/pkgconfig cmake -S . -B build
cmake --build build -j$(nproc)
```

Run the gateway and the echo agent, each in its own terminal:

```bash
cp teaport-sip.conf.sample teaport-sip.conf
./build/teaport-sip teaport-sip.conf
```

```bash
python3 examples/echo_brain.py /tmp/teaport-sip.sock
```

Then call `sip:svc@127.0.0.1` from a softphone on the same machine, with its transport set to
UDP, and talk to yourself.

To take real calls, set `bind_addr = 0.0.0.0`, `register = true`, and your provider's
`registrar_uri`, `username` and `password`, and `id_uri` to your address there (usually
`sip:USERNAME@PROVIDER`). The log says `[reg] REGISTERED` when it worked.

> [!WARNING]
> A SIP port on the internet will be found by scanners. By default the gateway
> logs requests that do not come from your trunk, but accepts them. Firewall the port, and
> move to `sip_source_filter = enforce` once the log shows your trunk is recognised:
> [how to](docs/DEPLOY.md#turning-on-the-source-allowlist).

## Documentation

| | |
|---|---|
| [PROTOCOL.md](docs/PROTOCOL.md) | The socket contract: frames, events, reconnecting |
| [CONFIGURATION.md](docs/CONFIGURATION.md) | Settings, the source allowlist, credentials, registrar failover |
| [DEPLOY.md](docs/DEPLOY.md) | Running it as a service, upgrading, rolling back |
| [TESTING.md](docs/TESTING.md) | The test suite, and what each test proves |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) | |

## Why a separate process

PJSIP is GPL, so this gateway is too. It shares no code or address space with your
agent, only a [documented socket protocol](docs/PROTOCOL.md). It was written for
[teaport](https://github.com/Teaspoon-AI/teaport), a local voice assistant, whose MIT-licensed
brain sits at the other end.

## License

Copyright © 2026 Teaspoon AI. GPL [version 2](LICENSE) or, at your option, any later
version. The example and a few test tools say MIT in their headers, so you can copy them into
your own agent ([LICENSES/MIT.txt](LICENSES/MIT.txt)). What a binary contains besides:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
