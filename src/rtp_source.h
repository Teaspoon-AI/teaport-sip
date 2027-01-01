// SPDX-License-Identifier: GPL-2.0-or-later
//
// A call's audio is taken only from the IP address its SDP names (rtp_source = sdp, the
// default). Left to itself, pjmedia takes RTP from any address and, when the packets keep
// coming (or the far end has not sent yet), sends the call's audio there from then on: that
// is how it finds a far end behind a NAT, and also how a stranger who sends to the media
// port could be heard by the brain and receive the bot's voice.
//
// So a media transport of ours sits between the stream and pjsua's UDP transport, and drops
// RTP and RTCP from any other IP before the stream sees it. The stream is what asks for the
// switch to a new address, so a dropped packet cannot cause one. RTCP is switched by the UDP
// transport itself, unasked: our transport therefore names the destination of every RTCP
// packet it sends, and that switch has no effect.
//
//   * The address is the one each stream is started with, so a re-INVITE or UPDATE that moves
//     the media moves it too. RTCP may also come from the address of an a=rtcp line.
//   * The port is not compared, and pjmedia goes on following it: NATs and SBCs that keep the
//     address but not the port are common, and whoever can send from the far end's own
//     address is the far end, or shares its NAT.
//   * An SDP on hold with c=0.0.0.0 names nobody: nothing is taken.
//
// It checks UDP source addresses, which can be forged: it is not authentication.
#pragma once

#include <string>

#include <pjmedia/transport.h>

namespace teaport {

// `base` wrapped in the filter, for Call::onCreateMediaTransport. The wrapper owns `base` and
// goes with it. `callId` is for the log. nullptr if that failed (logged, `base` closed): pjsua
// then refuses the call.
pjmedia_transport* filterRtpSource(pjmedia_transport* base, const std::string& callId);

}  // namespace teaport
