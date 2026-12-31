// SPDX-License-Identifier: GPL-2.0-or-later
//
// The brain socket protocol: one frame per SOCK_SEQPACKET datagram.
//
//   control  [ MSG_CONTROL | UTF-8 JSON, a flat object with a "type" ]
//   audio    [ MSG_AUDIO_* | stream, uint32 little-endian | S16LE PCM, 16 kHz mono ]
//
// docs/PROTOCOL.md is the contract.
#pragma once

#include <cstddef>
#include <cstdint>

namespace teaport {

// One-byte frame type tags.
enum : uint8_t {
    MSG_CONTROL   = 0x01,
    MSG_AUDIO_IN  = 0x20,  // gateway -> brain: the caller's audio
    MSG_AUDIO_OUT = 0x21,  // brain -> gateway: audio for the caller
    // 0x10 and 0x11 were protocol 0's audio, without a stream number. Not to be reused.
};

static constexpr int    PROTO_VERSION     = 1;
static constexpr int    SAMPLE_RATE_HZ    = 16000;
static constexpr int    CHANNELS          = 1;
static constexpr int    PTIME_MS          = 20;
static constexpr size_t BYTES_PER_FRAME   = 640;   // 16000 * 0.020 samples of 2 bytes
static constexpr size_t AUDIO_HEADER      = 5;     // type, stream

// The longest frame the gateway takes, and the longest it sends.
static constexpr size_t MAX_FRAME_IN      = 65536;
static constexpr size_t MAX_FRAME_OUT     = 2048;
// Brain audio waiting to be played: 60 s.
static constexpr size_t MAX_PLAYOUT_BYTES = 60 * 50 * BYTES_PER_FRAME;
// The most a caller's From or To may take in a message, escaped; and a mark's name.
static constexpr size_t MAX_PARTY_BYTES   = 512;
static constexpr size_t MAX_MARK_BYTES    = 64;

}  // namespace teaport
