#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The smallest brain: answers every call and plays the caller's voice back.

  python3 examples/echo_brain.py /tmp/teaport-sip.sock
"""
import json
import socket
import sys

CONTROL, AUDIO_IN, AUDIO_OUT = 0x01, 0x20, 0x21

gateway = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
gateway.connect(sys.argv[1])

# One frame per recv: a type byte, then JSON, or a 4-byte stream number and 16 kHz PCM.
while frame := gateway.recv(2048):
    kind, payload = frame[0], frame[1:]
    if kind == CONTROL:
        event = json.loads(payload)
        print(event)
        if event["type"] == "call.incoming":
            answer = {"type": "call.answer", "call_id": event["call_id"]}
            gateway.send(bytes([CONTROL]) + json.dumps(answer).encode())
    elif kind == AUDIO_IN:
        stream, pcm = payload[:4], payload[4:]
        gateway.send(bytes([AUDIO_OUT]) + stream + pcm)  # your voice agent goes here
