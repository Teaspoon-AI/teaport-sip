// SPDX-License-Identifier: GPL-2.0-or-later
//
// The trunk credentials go only to the trunk.
//
// The hole. pjsua puts the account's credentials on the dialog of every incoming call
// (pjsua_call_on_incoming, pjsua_call.c), and every request
// the gateway sends inside the call answers a 401/407 from that dialog's auth session:
//   BYE                 sip_inv.c (inv_handle_bye_response)
//   UPDATE              sip_inv.c (a session-timer refresh, sip_timer.c, or pjsua's
//                       codec lock, pjsua_call.c)
//   re-INVITE and any   sip_inv.c (a session-timer refresh; pjsua_call_reinvite2,
//   other request in    pjsua_call_update2, pjsua_call_send_request, that is pjsua2's
//   the call            Call::reinvite / update / sendRequest; DTMF as INFO,
//                       pjsua_call_send_dtmf, Call::sendDtmf)
//   a dialog with no    sip_dialog.c
//   invite usage
//   REFER / NOTIFY      evsub.c (pjsua_call_xfer, Call::xfer; never sent: the gateway
//                       transfers nothing, and refuses every REFER it receives,
//                       transfer_refusal.h)
// and sip_dialog.c adds the session's cached Authorization to every request
// the dialog sends after one challenge was answered. The far end of a call is whoever its
// Contact or Record-Route names, and the caller wrote both: a caller who reaches the SIP
// port directly, or forges an INVITE from a trunk address (the source allowlist checks
// only the packet's source, source_allowlist.h), and gets the call answered, challenges
// the gateway's BYE with a realm and nonce of its choosing and receives the trunk user's
// digest for them: an offline attack on the trunk password, and then toll fraud.
//
// The fix, three layers, each enough on its own for the paths it covers:
//   1. No call dialog keeps the credentials. TeaportAccount::onIncomingCall clears them
//      from the call's dialog (clearCallCredentials) before anything is sent in it, for
//      every incoming call, refused ones included. So pjsua's own fallback, which answers
//      a challenge from the dialog's session whenever the application's callback is not
//      asked or does not decide (sip_auth_client.c, then sip_inv.c etc.),
//      has nothing to answer with. That fallback runs, for one, for every challenge that
//      arrives after the account is gone (pjsua_acc.c; Endpoint::on_auth_challenge,
//      endpoint.cpp): at shutdown, ~TeaportAccount removes the account and the
//      BYEs of the calls it hangs up are still unanswered.
//   2. The application decides each challenge (onChallenge, from
//      TeaportAccount::onAuthChallenge; pjsua2 always installs the callback,
//      endpoint.cpp, and pjsua routes every incoming-call dialog's challenges to it,
//      pjsua_call.c). A challenge to a REGISTER is left to pjsua exactly as
//      before (the registration's own credentials, to the registrar it was sent to).
//      Anything else is answered only if
//        * the challenged request went to a trunk address (where the answer will go:
//          the retry is sent to the same place), and
//        * the call's INVITE came from a trunk address (noteInvite), and
//        * every digest realm in it is the conf's `realm` (any realm when that is `*`),
//      where a trunk address is one on the source allowlist (SourceAllowlist::isTrunk: the
//      registrar's addresses, every SRV target, and sip_source_allow), kept in every
//      sip_source_filter mode, off included. Answered from the account's own session
//      (AuthChallenge::respond, endpoint.cpp), refused with abandon(): a BYE
//      then ends the call at once (sip_inv.c), anything else fails on its own.
//      The destination is the test: it is where the digest goes. The challenge's source
//      is not checked, only logged: it proves nothing (a forger who receives the BYE can
//      send its 401 from a trunk address), an off-path forger cannot match the
//      transaction of a request that went to the trunk (its Via branch is random), and a
//      provider SBC may well answer from another address than the one we sent to. So a
//      challenge from a non-trunk address to a request that went to the trunk is
//      answered, and its line says where it came from.
//      The INVITE's source is the other test, because the destination is only the next
//      hop. A caller whose Record-Route names a trunk address gets our BYE routed through
//      the trunk with a Request-URI of its choosing, and a trunk that passes the answer on
//      as it is would hand it the digest. So a caller who reached us directly gets none.
//      The source is judged once, when the INVITE comes in, and kept in the call's dialog:
//      it lives exactly as long as the call, and a pjsua slot used again cannot inherit it.
//      Residual, by design: a call that the trunk did deliver, or an INVITE forged from a
//      trunk address (UDP), can still carry a Contact of the caller's own choosing. If the
//      trunk challenges our BYE to it, the answer goes to the trunk, which knows the
//      password anyway; whether the header travels onward is up to the trunk. The
//      Request-URI is not held against the call: a provider's SBC often hands over an
//      inner Contact that is on no list, and an unanswered challenge would leave the call
//      up, and billed, on the provider's side.
//   3. The egress guard: a module at PJSIP_MOD_PRIORITY_TRANSPORT_LAYER + 1 = 9, which
//      sees every request just before pjsip prints it (mod-msg-print, 8) and pjsua logs it
//      (7), refuses to send any request but a REGISTER that carries an Authorization or
//      Proxy-Authorization header (pjsip's own, or one written by hand) to an address
//      that is not a trunk address. Layers 1 and 2 mean it never fires; it is there for a
//      path nobody has thought of. It says so loudly ("BLOCKED") when it does.
//
// Not covered by layer 1: an INVITE with Replaces. pjsua sets up its dialog (credentials
// included) but never calls the account's on_incoming_call for it (pjsua_call.c),
// so clearCallCredentials never sees it. That is safe today only
// because transfer_refusal.h refuses every INVITE with Replaces 403 before pjsua sees it;
// layers 2 and 3 would still hold if it did not.
//
// Shutdown. Gateway::run waits (at most kShutdownByeWaitMs, gateway.h) for the BYEs of
// the calls it hung up to be answered before it removes the account, so a trunk challenge
// to one of them still reaches layer 2 and is answered. One that arrives later is refused
// by layer 1 (the account is gone, pjsua's fallback finds an emptied dialog), silently,
// and that call ends on our side only.
//
// What the trunk does. A trunk may challenge a BYE or a refresh it routed to us. Layer 2
// answers, provided the call came from and the request went to addresses on the allowlist:
// the registrar's SRV targets are on it; another call-delivery node needs sip_source_allow.
// A trunk challenge it refuses ends the call on our side only, and says so in an [auth]
// line.
//
// Threads. Challenges arrive on the SIP worker (threadCnt = 1), or on main while
// pjsua_destroy polls. The egress guard runs on whichever thread sends: the SIP worker,
// which also runs the brain's controls, or main at shutdown (hangupAllCalls,
// ~TeaportAccount). Nothing here holds a lock of its own across a call into pjsip;
// logMtx_ and the allowlist's lock are leaf locks.
//
// Logs. One [auth] line per challenge decided, and per request the guard blocked: the
// status, the method, the realm(s), and the challenge's source and the request's
// destination (ip:port). Never a username, a nonce, a digest, or a From/To/Contact user
// part. At most kLogPerWindow lines a second; the rest are counted and summed up in one
// line afterwards.
#pragma once

#include <chrono>
#include <mutex>
#include <string>

#include <pjsua2.hpp>

#include "config.h"

namespace teaport {

class SourceAllowlist;

class TrunkAuth {
public:
    static constexpr unsigned kLogPerWindow = 5;
    static constexpr long kWindowMs = 1000;
    // Realms named in one [auth] line; more are counted ("+N more").
    static constexpr unsigned kMaxRealmsLogged = 4;

    explicit TrunkAuth(SourceAllowlist& allow) : allow_(allow) {}
    TrunkAuth(const TrunkAuth&) = delete;
    TrunkAuth& operator=(const TrunkAuth&) = delete;

    // After libInit and SourceAllowlist::install, before the SIP transport exists:
    // registers the egress guard (layer 3). False (logged) if it could not. One per process.
    bool install(const Config& cfg);

    // Layer 1. From TeaportAccount::onIncomingCall (SIP worker, inside
    // pjsua_call_on_incoming: PJSUA_LOCK and the call's dialog lock held), before anything
    // is sent in the call's dialog. False if the dialog could not be found or still has
    // credentials (logged).
    bool clearCallCredentials(int callId);

    // For layer 2. From TeaportAccount::onIncomingCall, with the INVITE: remembers in the
    // call's dialog where it came from, and whether that is a trunk address.
    void noteInvite(int callId, const pjsip_rx_data* rdata);

    // Layer 2. From TeaportAccount::onAuthChallenge: answers (respond) or refuses (abandon)
    // a challenge to anything but a REGISTER, and leaves a REGISTER's to pjsua. The
    // refusals for an unknown transaction or destination are defensive: pjsip hands every
    // in-dialog challenge over with its client transaction, which has sent the request.
    void onChallenge(pj::OnAuthChallengeParam& prm);

    // Logs the count not logged yet. From main, once pjsua is gone.
    void flushLog();

private:
    static pj_status_t onTxRequest(pjsip_tx_data* tdata);
    static void onLogTimer(pj_timer_heap_t*, pj_timer_entry*);
    pj_status_t guard(pjsip_tx_data* tdata);
    // One line, unless this second's budget is spent (then counted for the summary).
    void log(const std::string& line);
    void summary(const char* when);

    SourceAllowlist& allow_;
    bool             hasCreds_ = false;  // register = true: the account has credentials
    std::string      realm_ = "*";       // the conf's realm

    std::mutex                            logMtx_;  // everything below
    std::chrono::steady_clock::time_point windowStart_{};
    unsigned                              logged_ = 0;
    unsigned                              unlogged_ = 0;
    bool                                  timerArmed_ = false;
    pj_timer_entry                        timer_{};
};

}  // namespace teaport
