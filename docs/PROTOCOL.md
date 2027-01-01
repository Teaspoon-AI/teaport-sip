# teaport-sip ⇄ brain socket protocol

**Version:** 1
**Transport:** `AF_UNIX`, `SOCK_SEQPACKET` (message boundaries preserved).
**Roles:** the **gateway** (`teaport-sip`) is the *server* and `listen()`s on `uds_path`
(`/tmp/teaport-sip.sock` in the sample config). The **brain**, your agent, is the *client*
and `connect()`s. Each gateway serves one brain at a time.

The brain never sees SIP or RTP, only decoded linear PCM and small JSON messages. It needs a
language that can open a `SOCK_SEQPACKET` UNIX socket: Python, C, C++, Rust and Go can;
Node.js cannot without a native module.

## Framing

Every datagram is one frame:

| type | name            | direction       | after the type byte                          |
|------|-----------------|-----------------|----------------------------------------------|
| 0x01 | `MSG_CONTROL`   | both            | a UTF-8 JSON object, flat                    |
| 0x20 | `MSG_AUDIO_IN`  | gateway → brain | stream (4 bytes), then the caller's audio    |
| 0x21 | `MSG_AUDIO_OUT` | brain → gateway | stream (4 bytes), then audio for the caller  |

The gateway never sends a frame longer than **2,048 bytes**, and takes frames of up to
**65,536 bytes**. Never send an empty one: it looks like a disconnect, and becomes one.

## Audio

Raw **S16LE PCM, 16 kHz, mono**, after the call's **stream number**: an unsigned 32-bit
little-endian integer, the `stream` of its `call.incoming`. Every call has another one. Echo
it in what you send: audio for a stream that is not the current call's is dropped, so what
you still send as a call ends never reaches the next caller.

**From the caller.** One frame every 20 ms (640 bytes of audio) while the call's media is up,
which can be shortly before `confirmed`. A brain that stops reading misses audio: when it
reads again it finds up to a second from when it stopped, and then the most recent second.
Check the stream here too: the last audio of a call can arrive after its `disconnected`, and
even after the next `call.incoming`.

**To the caller.** Send pieces of any size (whole samples, so an even number of bytes), as
fast as you like: the gateway queues them, up to **60 seconds**, and plays them in order.
What does not fit is dropped, and you get an `audio_full` error. You can send as soon as
you have `call.incoming`; it is played once the call's media is up. While the caller has the
call on hold, it waits. When the queue is empty the caller hears silence.

- To know when the caller has heard something, send [`audio.mark`](#brain--gateway) after it.
  To say goodbye and hang up, wait for the mark and about 0.3 s more, then send
  `call.hangup`: a hangup is immediate, drops what is still queued, and can cut off what is
  still on its way to the caller's phone.
- To stop talking (the caller interrupted), send [`audio.clear`](#brain--gateway).

## Control messages (JSON)

All control frames are a **flat** JSON object with a `"type"` field. Every message about a
call carries its `call_id`: the SIP `Call-ID`, cut to 128 bytes. There is one call at a time.

### gateway → brain

`hello` — sent immediately when the brain connects, and always the first frame
on a connection.
```json
{"type":"hello","proto":1,"role":"gateway","codec":"s16le",
 "rate":16000,"channels":1,"ptime_ms":20,"replay":true}
```
`"replay":true` in `hello` advertises that this gateway resynchronizes a brain
on connect (see [Brain (re)connect](#brain-reconnect)). Gateways that predate it
omit the field. Under one of those, a brain restarted mid-call gets `hello` and
nothing else about the call in progress, and the call is stranded. A supervisor
can read this field to decide whether restarting the brain alone is safe.

`call.incoming` — a new inbound INVITE arrived. Also sent, with `"replay":true`,
to a brain that connects while a call is in progress (see
[Brain (re)connect](#brain-reconnect)).
```json
{"type":"call.incoming","call_id":"<sip-call-id>","stream":7,
 "from":"\"Alice\" <sip:alice@host>","to":"<sip:svc@host>"}
```
`from` and `to` are the SIP headers' values. When one is longer than 512 bytes as JSON, it
comes without the display name, and cut if that is still too long. The caller's side writes them, so do not take `from` as proof of who is calling.

`call.state` — INVITE dialog state changed. `state` ∈
`null | calling | incoming | early | connecting | confirmed | disconnected`.
Also sent, with `"replay":true`, as part of a reconnect replay.
```json
{"type":"call.state","call_id":"<sip-call-id>","state":"confirmed"}
```

`replay` — optional boolean on `call.incoming` and `call.state`. `true` means the
message is not a new event: it re-describes a call that was already in progress
when this brain connected. Absent means `false` (a live event). A brain that
ignores the field still recovers the call, since the replay is an ordinary
`call.incoming` + `call.state` sequence; the flag only lets it tell a caller who is
mid-call from one who just dialled in (e.g. to say "sorry, I lost you for a moment"
instead of greeting them from scratch).

`dtmf` — a DTMF digit was received (RFC 2833 / SIP INFO).
```json
{"type":"dtmf","call_id":"<sip-call-id>","digit":"5"}
```
A call's first 40 digits come at any speed, and then 10 a second, saved up to 40 again while
it is slower. Digits beyond that are dropped; the log counts them.

`audio.mark` — the gateway has sent the caller everything you sent before the mark of this
`name`; or, with `"cleared":true`, an `audio.clear` dropped some of it. Do not count on marks
still waiting when the call ends or the brain disconnects, and ignore one you did not send.
```json
{"type":"audio.mark","call_id":"<sip-call-id>","name":"goodbye","cleared":false}
```

`error` — something you sent was not acted on. For your log: the connection and the call go
on. `message` is for people, and its wording may change.
```json
{"type":"error","code":"no_such_call","message":"..."}
```

| code | what was wrong |
|------|----------------|
| `bad_message` | not one whole JSON object, or a field missing or of the wrong kind |
| `unknown_type` | no such message |
| `no_such_call` | the `call_id` is not the current call's. Normal when a call has just ended |
| `call_failed` | `call.answer` or `call.hangup` was tried and failed. `call.state` still tells you if the call ends |
| `wrong_proto` | your `hello` names another protocol version |
| `wrong_stream` | audio for a stream that is not the current call's (told once, until the stream changes). Normal when a call has just ended |
| `bad_audio` | an audio frame without a whole stream number, or with half a sample |
| `audio_full` | more than 60 s of audio waiting (told once, until some fits again) |
| `too_many_marks` | more than 100 marks waiting |
| `unknown_frame` | no such frame type (told once per connection). 0x11 was protocol 0's audio |
| `too_long` | a frame over 65,536 bytes |

### brain → gateway

`hello` — optional, but send it: the gateway tells you if it speaks another version.
```json
{"type":"hello","proto":1,"role":"brain"}
```

`call.answer` — answer the active inbound call with 200 OK. Only needed when
the gateway runs with `auto_answer=false` (the call is ringing: `180 Ringing`
was sent when it came in). Answering a call that is answered already does nothing.

Both `call.answer` and `call.hangup` act on the active call only if their
`call_id` is its id: one naming another call (a late message for a call that has
ended) gets a `no_such_call` error, and so does one whose call ends before the gateway gets
to it. One without a `call_id`, or with one that is not a string, gets `bad_message`. The call is resolved
when the message arrives, so a control never acts on a call that came in after it,
and the gateway acts on controls in the order they arrive.
```json
{"type":"call.answer","call_id":"<sip-call-id>"}
```

`call.hangup` — end the active call, at once. One that was not answered yet is declined
(`603`).
```json
{"type":"call.hangup","call_id":"<sip-call-id>"}
```

`audio.clear` — drop the audio that has not been played yet. Marks in it come back with
`"cleared":true`. The caller can still hear what is on its way, usually well under 0.2 s.
```json
{"type":"audio.clear","call_id":"<sip-call-id>"}
```

`audio.mark` — tell me when everything sent before this has been played. `name` is yours to
choose, 1 to 64 bytes. With nothing queued, the answer comes at once. While the caller has the
call on hold, audio waits, and so do the marks behind it: a mark that is long overdue can mean
a hold, and `audio.clear` drops speech that has gone stale by then.
```json
{"type":"audio.mark","call_id":"<sip-call-id>","name":"goodbye"}
```

## Versions

`proto` in `hello` goes up when an agent written for the old number would stop working.
Without that, a gateway may add message types, fields, error codes and call states at any
time, so **ignore the ones you do not know**. A gateway speaks one version. The audio frame
types changed with version 1, so that an agent for version 0 is told so instead of being heard
as noise.

## Typical inbound-call sequence

```
brain connect
gateway → hello
  (caller dials in)
gateway → call.incoming {call_id, stream, from, to}
gateway → call.state {call_id, "confirmed"}       # after 200/ACK, media up
gateway ⇄ audio.in / audio.out (S16LE, ~50 fps)   # duration of the call
   ...
gateway → call.state {call_id, "disconnected"}    # BYE
```

The gateway places no calls of its own, and never transfers one: a
REFER (pjsua would dial its Refer-To target) and an INVITE carrying a `Replaces` header
(which would take over the call it names) are refused `403 Forbidden` by the gateway
itself, whatever the state of the line. It takes no subscriptions or messages either: every
SUBSCRIBE, NOTIFY and MESSAGE gets `403`. The brain hears nothing of them, and the call in
progress is untouched.

The gateway ends a call by itself when it rings, stays without media, or lasts longer than
the config allows ([call limits](CONFIGURATION.md#call-limits)). The brain gets the same
`disconnected` as when the caller hangs up.

One call at a time: an INVITE that arrives while a call is ringing or up is
answered `486 Busy Here` by the gateway itself, and the brain hears nothing of it
(no `call.incoming`). The call in progress is untouched.

The same goes for the gateway's other refusals: `503 Service
Unavailable` while it is shutting down, `503` for a new call once 16 audio or text
streams were set up in the last second, or 8 from the same IP address (a flood, or a trunk's
retry storm; no real line comes near it; an ordinary call is one stream, and an INVITE without
an offer counts as two), `400` for an offer that is not valid SDP, `415` for a
body that is not SDP, and `488 Not Acceptable Here` for an offer with more than two audio or text
streams. Inside a call, re-INVITEs that arrive faster than that get `491`, and other requests beyond 20
a second `503`; the call goes on. The brain hears of none of them. A call that is set up reaches the brain as
usual, so in a flood of INVITE+CANCEL the brain sees up to 16 short calls a second.

With `sip_source_filter = enforce`, a SIP request from an address that
is not the trunk's (the registrar's resolved addresses plus `sip_source_allow`) is
dropped before anything else in the gateway sees it, with no response. The brain hears
nothing of it either: such an INVITE never becomes a `call.incoming`. In the default
`log` mode such requests are handled as before and only logged.

The trunk's credentials answer a challenge inside a call only when the challenged
request went to a trunk address. When the gateway's BYE went anywhere
else and is challenged, it is not re-sent with credentials, and the call ends on the
gateway's side at once. Nothing changes for the
brain: it heard `disconnected` when the hangup was issued, as always.

With `auto_answer=false`, the gateway answers the INVITE with `180 Ringing` at
once (the caller hears ringback; the call goes to `early`), and the brain sends
`call.answer` when it is ready, between `call.incoming` and `confirmed` -- or
never: a call the brain does not answer rings until the caller gives up, the
far end times it out or the gateway refuses it (`ring_timeout`, 3 minutes unless
set), and ends with `disconnected` like any other.

```
gateway → call.incoming {call_id, from, to}
gateway → call.state {call_id, "incoming"}
gateway → call.state {call_id, "early"}           # 180 Ringing sent
   ... the caller hears it ring ...
brain   → call.answer {call_id}
gateway → call.state {call_id, "connecting"}      # 200 OK sent
gateway → call.state {call_id, "confirmed"}       # ACK, media up
```

## Brain (re)connect

The brain may disconnect and reconnect at any time — it crashed, it was restarted
on its own, a new build was deployed — and the gateway keeps any call up while it
is gone (the caller hears silence). **On every connect** the gateway
resynchronizes the new brain before anything else reaches it:

1. **Flush.** The playout queue (brain → caller) and the capture queue (caller →
   brain) are cleared, so the new brain starts clean. The playout queue is also
   flushed the moment a brain disconnects, so the caller does not hear the last
   ~1 s of a dead brain's speech after it died.
2. **`hello`**, as on any connect.
3. **Replay**, only if a call is in progress: `call.incoming` with the call's
   original `call_id`/`stream`/`from`/`to`, then `call.state` with its **current** state,
   both with `"replay":true`. The `call.state` is left out when no state has been
   sent for the call yet. pjsua reports the first one (`incoming`) just after the
   INVITE, and a brain that connects in between gets it live instead. A call that
   has reached `disconnected` is not replayed. That includes a call the gateway is
   hanging up: it reports `disconnected` the moment it issues the hangup, not when
   the far end answers the BYE.
4. Only then does the connection open to everything else: live control events,
   `dtmf`, and `audio_in` (which flows again straight away if the call's media is
   up; the protocol has no separate media message).

   If any handshake frame could not be sent (the socket refused it, e.g. ENOBUFS
   on a memory-starved box), the gateway does **not** open the connection. It
   shuts it down instead. A brain that got `hello` and `call.incoming` but no
   `call.state` would otherwise receive audio for a call it never builds a session
   for. The brain sees EOF, reconnects, and gets the whole handshake again.

```
brain B connects mid-call
gateway → hello
gateway → call.incoming {call_id, from, to, replay:true}
gateway → call.state {call_id, "confirmed", replay:true}
gateway ⇄ audio.in / audio.out                  # B builds its session and talks
   ...
gateway → call.state {call_id, "disconnected"}  # live, as usual
```

Guarantees the brain can rely on:

- `hello` is the first frame on every connection. Nothing (not a live
  `call.state`, not a single `audio_in` frame) reaches the brain before the
  replay is complete.
- **Every state change is delivered exactly once per connection**: either it is
  already reflected in the replayed `call.state`, or it arrives live after the
  replay. A brain never sees a replayed `confirmed` followed by a duplicate live
  `confirmed`, nor a replayed `incoming` followed by a live one, and never misses
  a transition that happened while it was connecting.
- The replayed state may be any state, not only `confirmed`. A brain that
  connects during call setup is replayed e.g. `incoming` or `connecting` (or only
  `call.incoming`, if no state has been sent yet). It then receives `confirmed`
  live, **without** `replay`, because the caller has not been greeted yet. With
  `auto_answer=false`, a replayed `incoming` or `early` call is still waiting for
  a `call.answer`.
- A brain that stops reading for so long that an event does not fit in the socket either is
  disconnected, so it never misses one without knowing: it reads EOF, reconnects, and is told
  where things stand. `dtmf` and `audio.mark` from that time are lost.
- A call that ends during or just after the replay is followed by a live
  `disconnected` as usual, so a replayed call is always torn down cleanly.
- A replay is rebuilt from the gateway's record on every connect and consumes
  nothing, so a brain that drops mid-replay and reconnects (or two reconnects in
  quick succession) just gets a complete replay on the next connection.
- A connection is either opened with a complete handshake or closed by the
  gateway without any live frame or audio on it, never left half-synchronized.
- One brain at a time: a second client that connects while one is attached
  waits in the listen backlog, receiving nothing, until the first disconnects,
  and is then served (including the replay) like any other connect.

`dtmf` is not replayed: digits are events, not state.
