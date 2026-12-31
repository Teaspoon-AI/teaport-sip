// SPDX-License-Identifier: GPL-2.0-or-later
//
// The gateway never transfers a call. The protocol is one inbound call
// and no outbound one, but pjsua follows a transfer by itself unless told not to:
//
//   REFER  pjsua answers 202 and INVITEs the Refer-To URI through the call's account
//          (pjsua_call.c, on_call_transferred, pjsua_call_make_call), with
//          the trunk's credentials when the account registers: toll fraud for anyone
//          who can get a REFER into an answered call. pjsua2 leaves the 202 unless the
//          call's Call::onCallTransferRequest changes it (endpoint.cpp), and asks
//          only when the call slot still points at a pj::Call (Call::lookup).
//   INVITE with Replaces
//          when it names a call that is up, pjsua answers it 200 and hangs the named call
//          up (pjsua_call_on_incoming, process_incoming_call_replace),
//          without ever calling the account's onIncomingCall: whoever learns a call's
//          identifiers takes it over.
//   SUBSCRIBE
//          pjsua accepts an out-of-dialog presence SUBSCRIBE (200, pjsua_pres.c), keeps the
//          subscription for the Expires the subscriber asks, NOTIFYs the Contact the
//          subscriber chose, and answers that target's digest challenge with the account's
//          credentials: the trunk password, for an offline attack. The gateway
//          uses no subscriptions at all, so every SUBSCRIBE is refused, any event, in a
//          dialog or not.
//   MESSAGE, NOTIFY
//          pjsua answers both 200 in a transaction, which holds ~15 KB for 32 s: 2000 a
//          second grew the gateway to 600 MB in 20 s. The gateway takes no messages and
//          has no subscriptions to be notified about.
//
// So a pjsip module refuses all of them before pjsua sees them, whatever the state of the
// line and whether or not a pj::Call is behind the dialog: every REFER, SUBSCRIBE, MESSAGE
// and NOTIFY, in a dialog or not, and every INVITE that carries a Replaces header. It sits
// just ahead of the dialog layer (PJSIP_MOD_PRIORITY_UA_PROXY_LAYER - 2) and behind the
// transaction layer. pjsua never sees them: no dialog usage, no subscription, no NOTIFY,
// no outbound INVITE, and the call in the dialog stays as it was.
//
// It answers statelessly (pjsip_endpt_respond_stateless), like pjsua's own refusals when
// it has no call slot (pjsua_call.c): one response for each request received and
// nothing kept. A transaction would hold ~15 KB for 32 s per refusal (a sustained 2000
// REFERs a second grew the gateway past 900 MB), and an INVITE transaction retransmits
// its 403 until it is ACKed, to wherever the request's Via says (maddr included), ~11
// times. A retransmitted request is simply answered again, with the same To-tag (pjsip
// derives it from the Via branch), and the ACK of a 403 finds no transaction and is
// dropped.
//
// 403 Forbidden, not 603 Decline: it is the gateway's policy, not a callee's choice, and
// "the request SHOULD NOT be repeated" (RFC 3261 21.4.4). The gateway already sends 603
// for something else (a brain's call.hangup of a call that still rings), and so does
// pjsip (a Replaces naming a call that has ended), so a 403 says this refusal and nothing
// else. The same 403 for SUBSCRIBE, not 489 Bad Event: a 489 must list the event packages
// that ARE supported (Allow-Events, RFC 6665), and pjsip still advertises
// presence there; a 403 says no to every package.
#pragma once

#include <string>

namespace teaport {

// The status of every request the module refuses.
constexpr int kTransferRefusal = 403;  // PJSIP_SC_FORBIDDEN

// Registers the module with pjsua's SIP endpoint: after libInit, before the SIP transport
// exists. One per process. False (logged) if it could not.
bool installTransferRefusal();

// One line per refusal (`what` and the request's Call-ID, never its From or Refer-To,
// which are the sender's to choose), at most a few a second; the rest are counted, and
// summed up in one line a second later. `target`: the request named a transfer target.
// These lines only: at log_level 4 and up (the built-in default),
// pjsip's own message logger writes every request it receives in full, From and
// Refer-To included.
void logTransferRefusal(const char* what, const std::string& callId, bool target);

// Logs the count not logged yet. From main, once pjsua is gone (its pending summary timer
// with it).
void flushTransferRefusalLog();

}  // namespace teaport
