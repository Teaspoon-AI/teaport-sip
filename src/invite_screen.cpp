// SPDX-License-Identifier: GPL-2.0-or-later
#include "invite_screen.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include <pjlib-util/sha1.h>   // the transaction keys of remembered refusals

#include <pjsip_ua.h>          // pjsip_rdata_get_dlg
#include <pjsua-lib/pjsua.h>   // pjsua_get_pjsip_endpt, pjsua_schedule_timer2, PJSUA_MAX_CALLS

#include "gateway.h"
#include "log_text.h"

// The budget in invite_screen.h, against the pjproject this is built with: a pjproject
// whose I/O queues are smaller, or that frees a closed socket's handle later than the
// window, or that has fewer call slots than the gateway asks for, fails the build here
// instead of aborting a gateway under a flood.
static_assert(teaport::InviteScreen::kWindowMs >= PJ_IOQUEUE_KEY_FREE_DELAY,
              "the call-setup window must outlast pjlib's delayed free of "
              "an I/O queue handle (PJ_IOQUEUE_KEY_FREE_DELAY)");
constexpr unsigned kMaxHandles =
    2 * (teaport::InviteScreen::kMaxSetups +
         teaport::InviteScreen::kMaxMediaLines * (teaport::InviteScreen::kCallSlots + 1));
static_assert(kMaxHandles <= PJ_IOQUEUE_MAX_HANDLES,
              "the calls pjsua may set up must fit pjmedia's I/O queue "
              "(2 handles for each media line, PJ_IOQUEUE_MAX_HANDLES)");
static_assert(teaport::InviteScreen::kCallSlots <= PJSUA_MAX_CALLS,
              "pjsua would silently clamp UaConfig::maxCalls to PJSUA_MAX_CALLS");

namespace teaport {

namespace {

InviteScreen* g_screen = nullptr;
pjsip_module  g_module = {};
pjsip_module  g_inDialog = {};

const char* const kReasonText[] = {
    "another call is in progress (486)",
    "the gateway is shutting down (503)",
    "too many new calls (503)",
    "too many media lines in its offer (488)",
    "too many media changes in the call (491)",
    "too many requests in the call (503)",
    "its SDP offer is not valid (400)",
    "its body is not SDP (415)",
};

}  // namespace

bool InviteScreen::install() {
    if (g_screen) {
        fprintf(stderr, "[gw] INVITE screen: already installed\n");
        return false;
    }
    g_module.name = pj_str(const_cast<char*>("mod-teaport-invite-screen"));
    g_module.id = -1;
    // Ahead of mod-pjsua (PJSIP_MOD_PRIORITY_APPLICATION), behind the transaction layer
    // (retransmissions) and the dialog layer (in-dialog requests).
    g_module.priority = PJSIP_MOD_PRIORITY_APPLICATION - 1;
    g_module.on_rx_request = &InviteScreen::onRxRequest;
    g_screen = this;
    pj_status_t st = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &g_module);
    if (st != PJ_SUCCESS) {
        g_screen = nullptr;
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(st, err, sizeof(err));
        fprintf(stderr, "[gw] INVITE screen: could not register the module: %s\n", err);
        return false;
    }
    g_inDialog.name = pj_str(const_cast<char*>("mod-teaport-reinvite-screen"));
    g_inDialog.id = -1;
    // Ahead of the dialog layer, behind the transaction layer.
    g_inDialog.priority = PJSIP_MOD_PRIORITY_UA_PROXY_LAYER - 1;
    g_inDialog.on_rx_request = &InviteScreen::onRxInDialog;
    st = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &g_inDialog);
    if (st != PJ_SUCCESS) {
        // g_screen stays: the first module is registered. install() failing is fatal.
        fprintf(stderr, "[gw] INVITE screen: could not register the re-INVITE module (%d)\n", st);
        return false;
    }
    fprintf(stderr, "[gw] INVITE screen: one call at a time (486), at most %u new calls per "
                    "%u ms, %u from one address (503 beyond), %u pjsua call slots: at most "
                    "%u of pjmedia's %d I/O queue handles\n",
            kMaxSetups, kWindowMs, kMaxSetupsPerSource, kCallSlots, kMaxHandles,
            static_cast<int>(PJ_IOQUEUE_MAX_HANDLES));
    return true;
}

pj_bool_t InviteScreen::onRxRequest(pjsip_rx_data* rdata) {
    return g_screen ? g_screen->screen(rdata) : PJ_FALSE;
}

pj_bool_t InviteScreen::onRxInDialog(pjsip_rx_data* rdata) {
    return g_screen ? g_screen->screenInDialog(rdata) : PJ_FALSE;
}

void InviteScreen::completeSdp(pjsip_rx_data* rdata) {
    const pjsip_rdata_sdp_info* info = pjsip_rdata_get_sdp_info(rdata);
    if (!info || !info->sdp || info->sdp->conn) return;
    for (unsigned i = 0; i < info->sdp->media_count; ++i) {
        pjmedia_sdp_media* m = info->sdp->media[i];
        if (m->conn) continue;  // one with a port has it: pjmedia's validation asks for it
        m->conn = PJ_POOL_ZALLOC_T(rdata->tp_info.pool, pjmedia_sdp_conn);
        m->conn->net_type = pj_str(const_cast<char*>("IN"));
        m->conn->addr_type = pj_str(const_cast<char*>("IP4"));
        m->conn->addr = pj_str(const_cast<char*>("0.0.0.0"));
    }
}

unsigned InviteScreen::mediaLines(pjsip_rx_data* rdata) {
    // The parse pjsua uses, cached in the request.
    const pjsip_rdata_sdp_info* info = pjsip_rdata_get_sdp_info(rdata);
    if (!info || !info->sdp)  // no offer: for an INVITE, pjsua makes one
        return rdata->msg_info.msg->line.req.method.id == PJSIP_INVITE_METHOD ? kMaxMediaLines : 0;
    static const pj_str_t kAudio = {const_cast<char*>("audio"), 5};
    static const pj_str_t kText = {const_cast<char*>("text"), 4};
    unsigned lines = 0;
    for (unsigned i = 0; i < info->sdp->media_count; ++i) {
        const pjmedia_sdp_media& m = *info->sdp->media[i];
        if (pj_stricmp(&m.desc.media, &kAudio) != 0 && pj_stricmp(&m.desc.media, &kText) != 0)
            continue;
        const pj_uint32_t proto = pjmedia_sdp_transport_get_proto(&m.desc.transport);
        if (m.desc.port != 0 && PJMEDIA_TP_PROTO_HAS_FLAG(proto, PJMEDIA_TP_PROTO_RTP_AVP) &&
            !PJMEDIA_TP_PROTO_HAS_FLAG(proto, PJMEDIA_TP_PROTO_RTP_SAVP))
            ++lines;
    }
    return lines;
}

InviteScreen::Reason InviteScreen::checkBody(pjsip_rx_data* rdata) {
    // The tests of pjsua_call_on_incoming, which makes them before it opens any media.
    if (!rdata->msg_info.msg->body) return kReasons;
    const pjsip_rdata_sdp_info* info = pjsip_rdata_get_sdp_info(rdata);
    if (!info) return kReasons;  // out of memory; pjsua's to deal with
    if (!info->body.ptr) return kBodyType;
    if (info->sdp_err != PJ_SUCCESS || !info->sdp || info->sdp->media_count == 0) return kBadOffer;
    return kReasons;
}

bool InviteScreen::admitLocked(unsigned lines, std::chrono::steady_clock::time_point now,
                               const std::string& source) {
    const auto window = std::chrono::milliseconds(kWindowMs);
    while (!setups_.empty() && now - setups_.front().at >= window) setups_.pop_front();
    if (setups_.size() + lines > kMaxSetups) return false;
    if (!source.empty()) {
        const auto same = std::count_if(setups_.begin(), setups_.end(),
                                        [&](const Setup& s) { return s.source == source; });
        if (static_cast<unsigned>(same) + lines > kMaxSetupsPerSource) return false;
    }
    setups_.insert(setups_.end(), lines, Setup{now, source});
    return true;
}

bool InviteScreen::admitRequestLocked(const std::string& tag, bool bye,
                                      std::chrono::steady_clock::time_point now) {
    const auto old = [now](std::chrono::steady_clock::time_point t) {
        return now - t >= std::chrono::milliseconds(kWindowMs);
    };
    for (auto it = requests_.begin(); it != requests_.end();) {
        auto& [reqs, byes] = it->second;
        while (!reqs.empty() && old(reqs.front())) reqs.pop_front();
        while (!byes.empty() && old(byes.front())) byes.pop_front();
        it = reqs.empty() && byes.empty() ? requests_.erase(it) : std::next(it);
    }
    auto& [reqs, byes] = requests_[tag];
    auto& seen = bye ? byes : reqs;
    if (seen.size() >= (bye ? kMaxByes : kMaxRequests)) return false;
    seen.push_back(now);
    return true;
}

pj_bool_t InviteScreen::screenInDialog(pjsip_rx_data* rdata) {
    const pjsip_method_e method = rdata->msg_info.msg->line.req.method.id;
    // An ACK can only answer an offer of ours, has no response to refuse it with, and
    // makes no transaction.
    if (method == PJSIP_ACK_METHOD) {
        completeSdp(rdata);
        return PJ_FALSE;
    }
    const pjsip_to_hdr* to = rdata->msg_info.to;
    if (!to || !to->tag.slen || !rdata->msg_info.from || !rdata->msg_info.cid) return PJ_FALSE;
    // No such dialog, or its call has ended: 481. Not left to the dialog layer, because
    // it looks at the tags only (sip_ua_layer.c, mod_ua_on_rx_request): with another
    // Call-ID the request would get to the dialog without having been counted here. And it
    // keeps an ended call's dialog for as long as requests keep coming.
    // The call is known by the dialog's own copy of our tag: a sender can write the tag in
    // upper or lower case, and pjsip matches either.
    bool live = false;
    std::string tag;
    if (pjsip_dialog* dlg = pjsip_ua_find_dialog(&rdata->msg_info.cid->id, &to->tag,
                                                 &rdata->msg_info.from->tag, PJ_TRUE)) {
        const pjsip_inv_session* inv = pjsip_dlg_get_inv_session(dlg);
        live = inv && inv->state != PJSIP_INV_STATE_DISCONNECTED;
        const pj_str_t& own = dlg->local.info->tag;
        tag.assign(own.ptr, static_cast<std::size_t>(own.slen));
        pjsip_dlg_dec_lock(dlg);
    }
    if (!live) {
        pjsip_endpt_respond_stateless(pjsua_get_pjsip_endpt(), rdata,
                                      PJSIP_SC_CALL_TSX_DOES_NOT_EXIST, nullptr, nullptr, nullptr);
        return PJ_TRUE;
    }
    completeSdp(rdata);
    const unsigned lines = mediaLines(rdata);

    const auto now = std::chrono::steady_clock::now();
    if (lines == 0 && method != PJSIP_INVITE_METHOD) {
        // Not remembered: its retransmission may as well be let through.
        bool logIt;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            if (admitRequestLocked(tag, method == PJSIP_BYE_METHOD, now)) return PJ_FALSE;
            logIt = logOneLocked(kRequests, false, now);
        }
        refuse(rdata, kRequests, false, logIt);
        return PJ_TRUE;
    }

    const std::string key = transactionKey(rdata);
    Reason why = kReasons;
    bool again = false, logIt = false;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!key.empty()) why = refusedBeforeLocked(key, now);
        again = why != kReasons;
        if (!again) {
            if (lines > kMaxMediaLines)
                why = kMedia;
            else if (!admitLocked(std::max(lines, 1u), now))
                why = kPending;
            else
                return PJ_FALSE;
            if (!key.empty()) rememberLocked(key, why, now);
        }
        logIt = logOneLocked(why, again, now);
    }
    refuse(rdata, why, again, logIt);
    return PJ_TRUE;
}

pj_bool_t InviteScreen::screen(pjsip_rx_data* rdata) {
    // An INVITE that pjsua_call_on_incoming would set up a call for; its own filter is the
    // same (pjsua_call.c). By the time a request gets here, behind the
    // transaction and dialog layers, none of the three tests below can fail: the dialog
    // layer has taken every request with a To-tag (sip_ua_layer.c), and a
    // request that matched a transaction or a dialog never reaches a module of this
    // priority. They stay as a cheap guard, so that this module could never refuse a
    // request of a call in progress should pjsip's dispatch ever change.
    const pjsip_msg* msg = rdata->msg_info.msg;
    if (msg->line.req.method.id != PJSIP_INVITE_METHOD) return PJ_FALSE;
    if (pjsip_rdata_get_dlg(rdata) || pjsip_rdata_get_tsx(rdata)) return PJ_FALSE;
    if (rdata->msg_info.to && rdata->msg_info.to->tag.slen) return PJ_FALSE;

    completeSdp(rdata);
    const auto now = std::chrono::steady_clock::now();
    const std::string key = transactionKey(rdata);

    // A retransmission of an INVITE refused here: the same refusal (invite_screen.h).
    Reason why = kReasons;  // kReasons: hand it to pjsua
    bool again = false, logIt = false;
    if (!key.empty()) {
        std::lock_guard<std::mutex> lk(mtx_);
        why = refusedBeforeLocked(key, now);
        if (why != kReasons) {
            again = true;
            logIt = logOneLocked(why, again, now);
        }
    }

    if (!again) {
        // The gateway's own refusals. Both are decided on this thread, the SIP worker,
        // which is the one that changes the active call and pjsua's call table
        // (onIncomingCall, the brain's controls, the calls' SIP events and pjsua's timers)
        // while the gateway runs. That is what lets lineBusy() read pjsua's call table
        // without PJSUA_LOCK, which onIncomingCall held and this module does not. main
        // ends calls only after the stop request (hangupAllCalls, ~TeaportAccount), and
        // that is checked first; a stop request landing between the two checks, with main
        // reaching its hangups inside that window, is the same race ~TeaportAccount's own
        // ownsSlot()/isActive() reads on main already accept. Not under mtx_: lineBusy()
        // takes the call registry's lock.
        if (!gw_.testRefuseLate()) {
            if (gw_.stopping())
                why = kStopping;
            else if (gw_.lineBusy())
                why = kBusy;
        }
        if (why == kReasons) why = checkBody(rdata);
        const unsigned lines = why == kReasons ? mediaLines(rdata) : 0;
        std::lock_guard<std::mutex> lk(mtx_);
        if (why == kReasons) {
            // Admitted, it is pjsua's from here, and counted whatever pjsua makes of it.
            // At least 1: a call that opens no media still takes a slot.
            if (lines > kMaxMediaLines)
                why = kMedia;
            else if (!admitLocked(std::max(lines, 1u), now, rdata->pkt_info.src_name))
                why = kOverload;
        }
        if (why != kReasons) {
            if (!key.empty()) rememberLocked(key, why, now);
            logIt = logOneLocked(why, again, now);
        }
    }
    if (why == kReasons) return PJ_FALSE;
    refuse(rdata, why, again, logIt);
    return PJ_TRUE;
}

void InviteScreen::refuse(pjsip_rx_data* rdata, Reason why, bool again, bool logIt) {
    // Statelessly, as pjsua refuses when its call slots are full: no transaction, so no
    // pjsip state per INVITE (the memory of refusals above is ours, bounded), and the
    // hop-by-hop ACK, finding no transaction, is dropped by the dialog layer. The To-tag
    // comes from the Via branch (pjsip_endpt_create_response), so a retransmission,
    // answered again from that memory, gets the same one. No Retry-After on the 503s:
    // an upstream proxy then tries another route, or gives up on this INVITE, rather than
    // holding the whole gateway off.
    static const pj_str_t kBusyText = pj_str(const_cast<char*>("Busy Here"));
    static const pj_str_t kStoppingText =
        pj_str(const_cast<char*>("Service Unavailable (gateway shutting down)"));
    static const pj_str_t kOverloadText =
        pj_str(const_cast<char*>("Service Unavailable (too many new calls)"));
    static const pj_str_t kMediaText =
        pj_str(const_cast<char*>("Not Acceptable Here (too many media lines)"));
    static const pj_str_t kPendingText = pj_str(const_cast<char*>("Request Pending"));
    static const pj_str_t kRequestsText =
        pj_str(const_cast<char*>("Service Unavailable (too many requests)"));
    static const pj_str_t kBadOfferText = pj_str(const_cast<char*>("Bad SDP"));
    static const pj_str_t kBodyTypeText = pj_str(const_cast<char*>("Unsupported Media Type"));
    pjsip_hdr extra;  // RFC 3261 21.4.13: a 415 says what would do
    pj_list_init(&extra);
    int code = PJSIP_SC_SERVICE_UNAVAILABLE;
    const pj_str_t* text = &kOverloadText;
    switch (why) {
        case kBusy:     code = PJSIP_SC_BUSY_HERE;           text = &kBusyText;     break;
        case kStopping:                                      text = &kStoppingText; break;
        case kMedia:    code = PJSIP_SC_NOT_ACCEPTABLE_HERE; text = &kMediaText;    break;
        case kPending:  code = PJSIP_SC_REQUEST_PENDING;     text = &kPendingText;  break;
        case kRequests:                                      text = &kRequestsText; break;
        case kBadOffer: code = PJSIP_SC_BAD_REQUEST;         text = &kBadOfferText; break;
        case kBodyType:
            code = PJSIP_SC_UNSUPPORTED_MEDIA_TYPE;
            text = &kBodyTypeText;
            if (pjsip_accept_hdr* accept = pjsip_accept_hdr_create(rdata->tp_info.pool)) {
                accept->values[accept->count++] = pj_str(const_cast<char*>("application/sdp"));
                pj_list_push_back(&extra, accept);
            }
            break;
        case kOverload:
        case kReasons:  break;
    }
    const pj_status_t st = pjsip_endpt_respond_stateless(pjsua_get_pjsip_endpt(), rdata, code,
                                                         text, &extra, nullptr);
    if (logIt) {
        const std::string cid = rdata->msg_info.cid ? logWord(rdata->msg_info.cid->id)
                                                    : std::string("(none)");
        fprintf(stderr, "[call] refusing %s %s from %s:%d%s: %s%s\n",
                why == kRequests                                     ? "a request in call"
                : rdata->msg_info.to && rdata->msg_info.to->tag.slen ? "a media change in call"
                                                                     : "incoming call",
                cid.c_str(),
                rdata->pkt_info.src_name, rdata->pkt_info.src_port,
                again ? " again (its INVITE retransmitted)" : "", kReasonText[why],
                st == PJ_SUCCESS ? "" : ", but the response could not be sent");
    }
}

std::string InviteScreen::transactionKey(const pjsip_rx_data* rdata) {
    // What identifies the INVITE's server transaction (RFC 3261 17.2.3: the top Via's
    // branch and sent-by; the Call-ID, From-tag and CSeq on top, for a UAC that predates
    // the magic cookie), and where the packet came from: a retransmission comes from the
    // same source, and a copy sent first from elsewhere by someone who learned a coming
    // INVITE's branch, Call-ID and From-tag must not stand for it.
    //
    // Every field whole, each prefixed with its length so that no two different sets of
    // fields read the same, and hashed (SHA-1) into a fixed 20-byte key: no truncation to
    // merge two transactions that differ late in a long header, and the memory does not
    // depend on what the sender puts in its headers. Finding a collision would take a
    // second preimage of SHA-1 for a key the attacker cannot see. Empty (nothing
    // remembered) without the headers; pjsip's parser requires all four of a request.
    const pjsip_via_hdr* via = rdata->msg_info.via;
    const pjsip_cid_hdr* cid = rdata->msg_info.cid;
    const pjsip_from_hdr* from = rdata->msg_info.from;
    const pjsip_cseq_hdr* cseq = rdata->msg_info.cseq;
    if (!via || !cid || !from || !cseq) return std::string();
    pj_sha1_context ctx;
    pj_sha1_init(&ctx);
    auto field = [&ctx](const void* p, std::size_t n) {
        const std::uint64_t len = n;
        pj_sha1_update(&ctx, reinterpret_cast<const pj_uint8_t*>(&len), sizeof(len));
        if (n) pj_sha1_update(&ctx, static_cast<const pj_uint8_t*>(p), n);
    };
    auto str = [&field](const pj_str_t& v) {
        field(v.ptr, v.slen > 0 ? static_cast<std::size_t>(v.slen) : 0);
    };
    auto num = [&field](long long v) { field(&v, sizeof(v)); };
    str(via->branch_param);
    str(via->sent_by.host);
    num(via->sent_by.port);
    str(cid->id);
    str(from->tag);
    num(cseq->cseq);
    field(rdata->pkt_info.src_name, std::strlen(rdata->pkt_info.src_name));
    num(rdata->pkt_info.src_port);
    pj_uint8_t digest[PJ_SHA1_DIGEST_SIZE];
    pj_sha1_final(&ctx, digest);
    return std::string(reinterpret_cast<const char*>(digest), sizeof(digest));
}

InviteScreen::Reason InviteScreen::refusedBeforeLocked(const std::string& key,
                                                       std::chrono::steady_clock::time_point now) {
    auto it = refused_.find(key);
    if (it == refused_.end()) return kReasons;
    if (now - it->second.at >= std::chrono::milliseconds(kRefusalTtlMs)) {
        refused_.erase(it);  // its order entry is now stale
        return kReasons;
    }
    return it->second.why;
}

void InviteScreen::rememberLocked(std::string key, Reason r,
                                  std::chrono::steady_clock::time_point now) {
    const std::uint64_t seq = ++refusedSeq_;
    // Forget the oldest: past their time, or beyond the bound. Stale order entries go too.
    while (!refusedOrder_.empty()) {
        const auto& front = refusedOrder_.front();
        auto it = refused_.find(front.first);
        const bool live = it != refused_.end() && it->second.seq == front.second;
        if (live && refused_.size() < kRefusalMemory &&
            now - it->second.at < std::chrono::milliseconds(kRefusalTtlMs))
            break;
        if (live) refused_.erase(it);
        refusedOrder_.pop_front();
    }
    refused_[key] = Refusal{r, now, seq};
    refusedOrder_.emplace_back(std::move(key), seq);
}

bool InviteScreen::logOneLocked(Reason r, bool again,
                                std::chrono::steady_clock::time_point now) {
    const auto window = std::chrono::milliseconds(kWindowMs);
    if (!logTimer_ && now - logStart_ >= window) {
        logStart_ = now;
        logged_ = 0;
    }
    if (logged_ < kLogPerWindow) {
        ++logged_;
        return true;
    }
    ++unlogged_[r];
    if (again) ++unloggedAgain_;
    if (!logTimer_) {
        // The summary at the end of this window, on the SIP worker. Should pjsua refuse
        // the timer (it is stopping), flushLog() writes it instead.
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            window - (now - logStart_)).count();
        if (left < 1) left = 1;
        if (pjsua_schedule_timer2(&InviteScreen::onLogTimer, this,
                                  static_cast<unsigned>(left)) == PJ_SUCCESS)
            logTimer_ = true;
    }
    return false;
}

void InviteScreen::onLogTimer(void* self) {
    static_cast<InviteScreen*>(self)->summary("in the last second");
}

void InviteScreen::summary(const char* when) {
    unsigned n[kReasons], again;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        for (int i = 0; i < kReasons; ++i) {
            n[i] = unlogged_[i];
            unlogged_[i] = 0;
        }
        again = unloggedAgain_;
        unloggedAgain_ = 0;
        logTimer_ = false;
        logStart_ = std::chrono::steady_clock::now();
        logged_ = 0;
    }
    unsigned total = 0;
    for (unsigned c : n) total += c;
    if (total)
        fprintf(stderr, "[call] ...and %u more requests refused %s, not logged one by one: "
                        "%u busy (486), %u while shutting down (503), %u over %u new calls "
                        "per %u ms or %u from one address (503), %u with too many media lines "
                        "(488), %u with a bad offer (400, 415), %u media changes (491) and %u "
                        "other requests (503) in a call; %u of them retransmissions answered "
                        "again\n",
                total, when, n[kBusy], n[kStopping], n[kOverload], kMaxSetups, kWindowMs,
                kMaxSetupsPerSource, n[kMedia], n[kBadOffer] + n[kBodyType], n[kPending],
                n[kRequests], again);
}

void InviteScreen::flushLog() {
    summary("before the gateway stopped");
}

}  // namespace teaport
