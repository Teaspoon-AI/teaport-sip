// SPDX-License-Identifier: GPL-2.0-or-later
//
// The INVITE screen: a PJSIP module that turns away, statelessly, the
// INVITEs the gateway is going to refuse anyway, before pjsua gives them a call slot
// and media sockets, and caps how many calls pjsua sets up a second.
//
// Why. pjsua handles a new INVITE in pjsua_call_on_incoming (pjsua_call.c): it
// allocates a call slot (alloc_call_id), builds the dialog and INVITE session,
// and creates the call's media transport (pjsua_media_channel_init), an RTP and
// an RTCP socket in pjmedia's I/O queue, all BEFORE the account's on_incoming_call,
// where TeaportAccount::onIncomingCall used to refuse a second caller 486.
// pjmedia's I/O queue has PJ_IOQUEUE_MAX_HANDLES (64) handles (pjmedia/endpoint.c;
// pjsua gives the media endpoint an I/O queue of its own, media_cfg.has_ioqueue), and
// the select I/O queue takes a closed socket's handle back only
// PJ_IOQUEUE_KEY_FREE_DELAY (500 ms) after the close (ioqueue_select.c).
// Beyond that the next call gets no media, or, with pjproject's assertions on
// (pj_ioqueue_register_sock2), the gateway aborts: ~31 refusals in a burst while a
// call rang, or more than ~60 call setups a second, were enough.
//
// What. The module runs ahead of pjsua's own (mod-pjsua is PJSIP_MOD_PRIORITY_APPLICATION;
// this one is one less), and behind the transaction and dialog layers. The dialog layer
// (mod-ua, priority 32) takes every request with a To-tag: a re-INVITE goes to its
// dialog, one with no dialog gets 481 (sip_ua_layer.c). The transaction layer
// absorbs the retransmissions of an INVITE that pjsua took, but not of one refused here:
// a stateless answer leaves no transaction, so mod_tsx_layer_on_rx_request
// (sip_transaction.c) passes the retransmission up as if it were new. So this
// module sees initial INVITEs, and the retransmissions of the ones it refused. It
// answers statelessly, the way pjsua itself refuses an INVITE when every call slot is
// taken (pjsip_endpt_respond_stateless, pjsua_call.c), with
//   503  once the gateway is stopping (it used to be TeaportAccount's);
//   486  while a call is ringing or up (one call at a time);
//   488  when its offer has too many media lines (see the budget below);
//   400  when its offer does not parse or has no media, and 415 when its body is not SDP,
//        as pjsua would, but at no cost to the budget;
//   503  when kMaxSetups media lines were already set up in the last kWindowMs, or
//        kMaxSetupsPerSource of them for the same IP address.
// None of them reaches pjsua: no call slot, no media socket, no call.incoming for the
// brain (which never heard of refused callers), and pjsua's slot round-robin does not
// move (refusals used to move it, which put a new call in an old one's slot).
// TeaportAccount::onIncomingCall keeps its own checks as the backstop.
//
// Retransmissions. A refused INVITE is remembered (its top Via branch and sent-by, Call-ID,
// From-tag and CSeq: the transaction, plus the packet's source address and port; every
// field whole, hashed into a fixed-size key) with its refusal for kRefusalTtlMs, 64 x T1,
// the longest a UAC retransmits an INVITE. A retransmission gets that refusal again, with the
// same To-tag (pjsip derives it from the Via branch), however the line or the cap has
// changed since: it is the same transaction, and setting it up as a new call would ring a
// caller who has already been told 486 or 503 (and a phantom call the brain would hear
// of). A new INVITE is a new transaction, with a new branch, so this never turns one
// away, however long its branch and however much of it it shares with a refused one's;
// nor does a copy of it that someone else sent first from another source. The memory holds
// the last kRefusalMemory refusals: under a flood it forgets within milliseconds, and a retransmission it forgot is screened like a new INVITE
// again (still within the cap below), which is the worst case, not an abort.
//
// The budget, in media lines. pjsua opens a transport (two handles) for every audio or
// text line of an offer that it could accept, up to 16, and drops the ones beyond its one
// audio and one text stream only after the negotiation; for an INVITE without an offer it
// opens one of each itself. A re-INVITE or UPDATE inside a call does the same for each
// line it adds or moves. So:
//   * an offer with more than kMaxMediaLines such lines is refused 488;
//   * the lines of every new INVITE, re-INVITE and offer are counted, and at most
//     kMaxSetups are let through per kWindowMs (503 beyond; 491 inside a call, which asks
//     the far end to try again in a moment);
//   * new INVITEs from one IP address get at most kMaxSetupsPerSource of them, in media
//     lines too, so that one host whose INVITEs come to nothing (pjsua refuses them, or
//     they are canceled at once) cannot keep everyone else's out. UDP addresses can be
//     forged: many hosts, or one that lies, still can. sip_source_filter = enforce drops
//     those before they get here, unless the address they forge is the trunk's.
// pjsua's call slots are capped at kCallSlots (UaConfig::maxCalls, set at runtime;
// pjproject's PJSUA_MAX_CALLS is only the ceiling). A line holds its handles until 500 ms
// after it closes, and pjsua closes a call's media before it frees the call's slot
// (pjsua_call_on_state_changed). So at any moment the handles in use belong to lines
// opened in the last kWindowMs (at least the free delay), or to older ones: kMaxMediaLines
// for each call slot, and as many again for the one call that is up, whose re-INVITE
// without an offer keeps old and new lines side by side until its ACK:
//     2 * (kMaxSetups + kMaxMediaLines * (kCallSlots + 1)) handles, checked against the
//     installed pjproject's PJ_IOQUEUE_MAX_HANDLES at build time (invite_screen.cpp).
// Which lines count follows pjsua's sort_media (pjsua_media.c) with SRTP disabled, as it
// is here: port 0, SAVP and video lines open nothing. Enabling SRTP or video must change
// mediaLines() with it.
//
// Requests inside a call are looked at by a second module, ahead of the dialog layer (as
// in transfer_refusal.h: what the dialog layer has taken cannot be refused statelessly)
// and only when they match a dialog, so nobody outside the call can spend its budget; the
// others get 481.
// Those without media (OPTIONS, INFO, an UPDATE that refreshes the session, any method)
// are capped too: pjsip keeps a transaction of about 15 KB for 32 s for each, so a caller
// sending them as fast as it can would take gigabytes. BYE has a cap of its own, so that
// no flood of the others can keep a call from ending. The caps are for each call, and a
// call that has ended has none (481), so nobody can use up another caller's. The
// transactions outlive their call, so the most memory they can take is kMaxSetups calls a
// second, each with its kMaxRequests, for 32 s: under 200 MB.
//
// Both modules also complete the SDP they see (completeSdp). pjmedia accepts a switched-off
// media line (port 0) that has no c= line, its own or the session's, and then pjsua
// dereferences the missing one, or fails to make an answer.
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

#include <pjsip.h>

namespace teaport {

class Gateway;

class InviteScreen {
public:
    // pjsua call slots (UaConfig::maxCalls). The protocol has one call; the others are for
    // the call that is ending while the next one is set up, and for the backstop's
    // refusals. pjsua's own default for PJSUA_MAX_CALLS is 4 as well.
    static constexpr unsigned kCallSlots = 4;
    // Audio and text lines an offer may have: pjsua uses one of each (real-time text).
    static constexpr unsigned kMaxMediaLines = 2;
    // Media lines pjsua may set up per window, so as many ordinary calls: far above any
    // real line (a trunk rings us a few times a minute), far below what pjmedia's I/O
    // queue can take (see above).
    static constexpr unsigned kMaxSetups = 16;
    static constexpr unsigned kMaxSetupsPerSource = kMaxSetups / 2;
    static constexpr unsigned kWindowMs = 1000;
    // Requests without media, and BYEs, let through per window inside one call.
    static constexpr unsigned kMaxRequests = 20;
    static constexpr unsigned kMaxByes = 4;
    // Refusals logged one by one per window; the rest are counted, and summed up in one
    // line when the window ends. That keeps a flood out of the journal at
    // log level 3; at 4 (log_level / app_log_level) pjsua's own
    // trace still logs every SIP message.
    static constexpr unsigned kLogPerWindow = 5;
    // Refusals remembered for their retransmissions (see above): 64 x T1 (500 ms), and
    // at most this many, the oldest forgotten first. Keys are 20-byte digests, so the
    // memory is bounded too (a few hundred KB at most).
    static constexpr unsigned kRefusalMemory = 1024;
    static constexpr unsigned kRefusalTtlMs = 64 * 500;

    explicit InviteScreen(Gateway& gw) : gw_(gw) {}
    InviteScreen(const InviteScreen&) = delete;
    InviteScreen& operator=(const InviteScreen&) = delete;

    // Registers the module with pjsua's SIP endpoint: after libInit, before the SIP
    // transport exists. One InviteScreen per process. False (logged) if it could not.
    bool install();
    // Logs the refusals not logged yet. From main, once pjsua is gone (no more INVITEs).
    void flushLog();

private:
    enum Reason { kBusy, kStopping, kOverload, kMedia, kPending, kRequests, kBadOffer, kBodyType,
                  kReasons };

    static pj_bool_t onRxRequest(pjsip_rx_data* rdata);
    static void onLogTimer(void* self);
    static pj_bool_t onRxInDialog(pjsip_rx_data* rdata);
    pj_bool_t screen(pjsip_rx_data* rdata);
    pj_bool_t screenInDialog(pjsip_rx_data* rdata);
    // The media lines pjsua would open transports for on this request.
    static unsigned mediaLines(pjsip_rx_data* rdata);
    // kBadOffer or kBodyType for an INVITE whose body pjsua would refuse, or kReasons.
    static Reason checkBody(pjsip_rx_data* rdata);
    // Gives switched-off media lines without a c= line one (see above). The parsed SDP is
    // cached in the request, so pjsua sees it completed.
    static void completeSdp(pjsip_rx_data* rdata);
    // Under mtx_: counts a request without media against the caps of the call with this
    // local tag, or false.
    bool admitRequestLocked(const std::string& tag, bool bye, std::chrono::steady_clock::time_point now);
    // Under mtx_: counts `lines` against the window, or false if they do not fit. `source`:
    // the IP address of a new INVITE; empty inside a call, where only the total counts.
    bool admitLocked(unsigned lines, std::chrono::steady_clock::time_point now,
                     const std::string& source = std::string());
    void refuse(pjsip_rx_data* rdata, Reason why, bool again, bool logIt);
    // Under mtx_: whether this refusal gets a line of its own. `again`: a retransmission.
    bool logOneLocked(Reason r, bool again, std::chrono::steady_clock::time_point now);
    static std::string transactionKey(const pjsip_rx_data* rdata);
    // Under mtx_: the refusal remembered for this transaction, or kReasons.
    Reason refusedBeforeLocked(const std::string& key, std::chrono::steady_clock::time_point now);
    void rememberLocked(std::string key, Reason r, std::chrono::steady_clock::time_point now);
    void summary(const char* when);

    Gateway& gw_;
    // On the SIP worker (the module and its timer), or on main inside pjsua_destroy and at
    // flushLog once the worker has stopped: one thread at a time, so the lock is never
    // contended; it is there so that nothing has to rely on that.
    std::mutex mtx_;
    struct Setup {
        std::chrono::steady_clock::time_point at;
        std::string source;
    };
    std::deque<Setup> setups_;  // one per media line, so at most kMaxSetups
    // By local tag, the requests and the BYEs in each live call; empty ones are dropped.
    using Times = std::deque<std::chrono::steady_clock::time_point>;
    std::unordered_map<std::string, std::pair<Times, Times>> requests_;
    std::chrono::steady_clock::time_point logStart_{};
    unsigned logged_ = 0;
    unsigned unlogged_[kReasons] = {};
    unsigned unloggedAgain_ = 0;  // of unlogged_, retransmissions answered again
    bool logTimer_ = false;  // a summary is scheduled
    // The remembered refusals, by transaction key, and their keys oldest first; an order
    // entry whose sequence number no longer matches its map entry is stale (that key was
    // forgotten, or remembered again later) and is skipped.
    struct Refusal {
        Reason why;
        std::chrono::steady_clock::time_point at;
        std::uint64_t seq;
    };
    std::unordered_map<std::string, Refusal> refused_;
    std::deque<std::pair<std::string, std::uint64_t>> refusedOrder_;
    std::uint64_t refusedSeq_ = 0;
};

}  // namespace teaport
