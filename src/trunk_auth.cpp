// SPDX-License-Identifier: GPL-2.0-or-later
#include "trunk_auth.h"

#include <cstdio>
#include <cstring>

#include <pjsua-lib/pjsua.h>
// For pjsua_var.calls[]: pjsua has no public way to reach a call's dialog. pjsua2 itself
// reads the same table (endpoint.cpp, on_create_media_transport). Only clearCallCredentials
// uses it, under PJSUA_LOCK.
#include <pjsua-lib/pjsua_internal.h>

#include "source_allowlist.h"

namespace teaport {

namespace {

TrunkAuth*   g_auth = nullptr;
pjsip_module g_module = {};

std::string addrText(const pj_sockaddr& sa) {
    char buf[PJ_INET6_ADDRSTRLEN + 10];
    if (!pj_sockaddr_has_addr(&sa)) return "(unknown)";
    pj_sockaddr_print(&sa, buf, sizeof(buf), 3);  // "ip:port", "[v6]:port"
    return buf;
}

// Printable ASCII only, at most `max` characters, and no quotes: the sender chose it.
std::string printable(const pj_str_t& s, size_t max = 64) {
    std::string out;
    for (pj_ssize_t i = 0; i < s.slen; ++i) {
        if (out.size() == max) {
            out += "...";
            break;
        }
        const char c = s.ptr[i];
        out += (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') ? c : '?';
    }
    return out;
}

std::string methodText(const pjsip_method& m) { return printable(m.name, 24); }

bool isCredentialHeader(const pjsip_hdr* hdr) {
    if (hdr->type == PJSIP_H_AUTHORIZATION || hdr->type == PJSIP_H_PROXY_AUTHORIZATION)
        return true;
    // A header someone wrote by hand (pjsua2's SipHeader) is a generic one: go by name.
    static const pj_str_t kAuth = {const_cast<char*>("Authorization"), 13};
    static const pj_str_t kProxyAuth = {const_cast<char*>("Proxy-Authorization"), 19};
    return pj_stricmp(&hdr->name, &kAuth) == 0 || pj_stricmp(&hdr->name, &kProxyAuth) == 0;
}

}  // namespace

bool TrunkAuth::install(const Config& cfg) {
    static_assert(PJSIP_MOD_PRIORITY_TRANSPORT_LAYER + 1 < PJSIP_MOD_PRIORITY_TSX_LAYER,
                  "the egress guard must be below the transaction layer");
    if (g_auth) {
        fprintf(stderr, "[auth] trunk credentials guard: already installed\n");
        return false;
    }
    hasCreds_ = cfg.doRegister;
    realm_ = cfg.realm.empty() ? "*" : cfg.realm;
    // The guard sees a request after every module above it (they run highest priority
    // first, sip_endpoint.c endpt_on_tx_msg) and before pjsip prints it and pjsua logs it.
    pj_timer_entry_init(&timer_, 0, this, &TrunkAuth::onLogTimer);
    g_module.name = pj_str(const_cast<char*>("mod-teaport-trunk-auth"));
    g_module.id = -1;
    g_module.priority = PJSIP_MOD_PRIORITY_TRANSPORT_LAYER + 1;
    g_module.on_tx_request = &TrunkAuth::onTxRequest;
    g_auth = this;
    const pj_status_t st = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &g_module);
    if (st != PJ_SUCCESS) {
        g_auth = nullptr;
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(st, err, sizeof(err));
        fprintf(stderr, "[auth] could not register the trunk credentials guard: %s\n", err);
        return false;
    }
    if (hasCreds_)
        fprintf(stderr, "[auth] the trunk credentials answer the registrar's challenges, and "
                        "a challenge inside a call only when the request went to an address "
                        "on the allowlist (realm %s%s%s)\n",
                realm_ == "*" ? "" : "\"", realm_ == "*" ? "any" : realm_.c_str(),
                realm_ == "*" ? "" : "\"");
    return true;
}

// ---------------------------------------------------------------------------
// Layer 1: the call's dialog keeps no credentials
// ---------------------------------------------------------------------------

bool TrunkAuth::clearCallCredentials(int callId) {
    pjsip_dialog* dlg = nullptr;
    // pjsua_var.calls has pjsua_call_get_max_count() entries (allocated at pjsua_init).
    if (pjsua_var.calls && callId >= 0 &&
        callId < static_cast<int>(pjsua_call_get_max_count())) {
        const pjsua_call& call = pjsua_var.calls[callId];
        // inv is set before the media are (pjsua_call.c) and before pjsua calls the
        // account, or pjsua2 does from on_create_media_transport.
        dlg = call.inv ? call.inv->dlg : call.async_call.dlg;
    }
    if (!dlg) {
        fprintf(stderr, "[auth] ERROR: call slot %d has no dialog to clear the trunk "
                        "credentials from; the egress guard still keeps them from any "
                        "address that is not the trunk's\n", callId);
        return false;
    }
    if (dlg->auth_sess.parent) {
        // A shared session (AccountSipConfig::useSharedAuth, which Gateway::run turns off):
        // clearing it would clear the account's, REGISTER included.
        fprintf(stderr, "[auth] ERROR: call slot %d's dialog shares the account's auth "
                        "session; not cleared\n", callId);
        return false;
    }
    if (dlg->auth_sess.cred_cnt) {
        // The session's own copies (pj_strdup into the dialog's pool, sip_auth_client.c):
        // wiped, so the password is not left in the pool until the dialog
        // goes, then forgotten.
        for (unsigned i = 0; i < dlg->auth_sess.cred_cnt; ++i) {
            pj_str_t& d = dlg->auth_sess.cred_info[i].data;
            if (d.ptr && d.slen > 0) pj_bzero(d.ptr, static_cast<pj_size_t>(d.slen));
        }
        pjsip_cred_info none{};  // set_credentials asserts a non-NULL array even for 0
        pjsip_auth_clt_set_credentials(&dlg->auth_sess, 0, &none);
    }
    // Nothing was answered in this dialog yet, so nothing is cached for sip_dialog.c
    // to add pre-emptively; and the preference stays pjsua's default (no
    // initial Authorization).
    if (dlg->auth_sess.cred_cnt || dlg->auth_sess.pref.initial_auth) {
        fprintf(stderr, "[auth] ERROR: call slot %d's dialog still holds credentials\n", callId);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Layer 2: each challenge, decided
// ---------------------------------------------------------------------------

void TrunkAuth::onChallenge(pj::OnAuthChallengeParam& prm) {
    pjsip_rx_data* rdata = static_cast<pjsip_rx_data*>(prm.rdata.pjRxData);
    pjsip_transaction* tsx = rdata ? pjsip_rdata_get_tsx(rdata) : nullptr;
    const pjsip_method* method = tsx ? &tsx->method
                               : rdata && rdata->msg_info.cseq ? &rdata->msg_info.cseq->method
                                                               : nullptr;
    // The registration's own, as before: its credentials, to the registrar it was sent
    // to (pjsua answers from the registration's session when the callback leaves it).
    if (method && method->id == PJSIP_REGISTER_METHOD) return;

    const int code = rdata && rdata->msg_info.msg ? rdata->msg_info.msg->line.status.code : 0;
    std::string realms;
    unsigned nRealms = 0;
    bool realmsOk = true, digest = false;
    if (rdata && rdata->msg_info.msg) {
        static const pj_str_t kDigest = {const_cast<char*>("Digest"), 6};
        const pjsip_hdr_e want = code == PJSIP_SC_PROXY_AUTHENTICATION_REQUIRED
                                     ? PJSIP_H_PROXY_AUTHENTICATE : PJSIP_H_WWW_AUTHENTICATE;
        const pj_str_t conf = pj_str(const_cast<char*>(realm_.c_str()));
        for (auto* hdr = static_cast<pjsip_www_authenticate_hdr*>(
                 pjsip_msg_find_hdr(rdata->msg_info.msg, want, nullptr));
             hdr; hdr = static_cast<pjsip_www_authenticate_hdr*>(
                      pjsip_msg_find_hdr(rdata->msg_info.msg, want, hdr->next))) {
            if (pj_stricmp(&hdr->scheme, &kDigest) != 0) continue;
            digest = true;
            const pj_str_t& r = hdr->challenge.digest.realm;
            // The first kMaxRealmsLogged, then a count: the challenger chooses how many.
            if (++nRealms <= kMaxRealmsLogged)
                realms += std::string(realms.empty() ? "" : ", ") + "\"" + printable(r) + "\"";
            // pjsip matches a credential's realm case-insensitively (auth_find_cred).
            if (realm_ != "*" && pj_stricmp(&r, &conf) != 0) realmsOk = false;
        }
    }
    if (nRealms > kMaxRealmsLogged)
        realms += " +" + std::to_string(nRealms - kMaxRealmsLogged) + " more";
    // Where the request went (where an answer would go: the retry takes the same route).
    pj_sockaddr dst;
    pj_bzero(&dst, sizeof(dst));
    if (tsx && tsx->addr_len > 0)
        pj_memcpy(&dst, &tsx->addr, sizeof(dst));
    else if (tsx && tsx->last_tx && tsx->last_tx->tp_info.dst_addr_len > 0)
        pj_memcpy(&dst, &tsx->last_tx->tp_info.dst_addr, sizeof(dst));
    std::string dstMatch;
    const bool dstKnown = pj_sockaddr_has_addr(&dst);
    const bool dstTrunk = dstKnown && allow_.isTrunk(dst, &dstMatch);
    const bool srcTrunk = rdata && allow_.isTrunk(rdata->pkt_info.src_addr);

    const char* refused = nullptr;
    if (!hasCreds_) refused = "no trunk account (register = false)";
    else if (!tsx || !method) refused = "no transaction to tell where the request went";
    else if (!dstKnown) refused = "the request's destination is unknown";
    else if (!dstTrunk) refused = "the request went to an address that is not the trunk's";
    // Not the challenge's source: it proves nothing (UDP; and a forger who received the
    // request can send its 401 from a trunk address), and an off-path forger cannot match
    // the transaction of a request that went to the trunk. The destination decides who
    // gets the digest. A provider whose SBC answers from another address is still answered.
    else if (!digest) refused = "no digest challenge in it";
    else if (!realmsOk) refused = "the realm is not the conf's realm";

    std::string line = "[auth] " + std::to_string(code) + " to " +
                       (method ? methodText(*method) : std::string("(unknown)")) + " from " +
                       (rdata ? addrText(rdata->pkt_info.src_addr) : std::string("(unknown)")) +
                       ", realm " + (realms.empty() ? std::string("(none)") : realms) +
                       ", for a request sent to " + (dstKnown ? addrText(dst) : "(unknown)");
    if (refused) {
        prm.challenge.abandon();
        line += ": not answered: " + std::string(refused);
    } else {
        const pj_status_t st = prm.challenge.respond();
        line += ": answered with the trunk credentials (" + dstMatch + ")";
        if (!srcTrunk)
            line += "; the challenge came from an address that is not a trunk address (the "
                    "request went to one)";
        if (st != PJ_SUCCESS) {
            char err[PJ_ERR_MSG_SIZE];
            pj_strerror(st, err, sizeof(err));
            line += ", but the authenticated request was not sent: " + std::string(err);
        }
    }
    log(line);
}

// ---------------------------------------------------------------------------
// Layer 3: the egress guard
// ---------------------------------------------------------------------------

pj_status_t TrunkAuth::onTxRequest(pjsip_tx_data* tdata) {
    TrunkAuth* self = g_auth;
    return self ? self->guard(tdata) : PJ_SUCCESS;
}

pj_status_t TrunkAuth::guard(pjsip_tx_data* tdata) {
    const pjsip_msg* msg = tdata->msg;
    if (!msg || msg->type != PJSIP_REQUEST_MSG) return PJ_SUCCESS;
    // A REGISTER goes where registrar_uri resolves, which no peer chooses.
    if (msg->line.req.method.id == PJSIP_REGISTER_METHOD) return PJ_SUCCESS;
    const pjsip_hdr* cred = nullptr;
    for (const pjsip_hdr* hdr = msg->hdr.next; hdr != &msg->hdr; hdr = hdr->next) {
        if (isCredentialHeader(hdr)) {
            cred = hdr;
            break;
        }
    }
    if (!cred) return PJ_SUCCESS;
    // pjsip_transport_send sets the destination before it hands the request to the
    // modules (sip_transport.c).
    if (tdata->tp_info.dst_addr_len > 0 && allow_.isTrunk(tdata->tp_info.dst_addr))
        return PJ_SUCCESS;
    log("[auth] BLOCKED a " + methodText(msg->line.req.method) + " carrying credentials (" +
        printable(cred->name, 24) + ") to " +
        (tdata->tp_info.dst_addr_len > 0 ? addrText(tdata->tp_info.dst_addr)
                                         : std::string("(unknown)")) +
        ", which is not a trunk address: not sent (this should never happen, "
        "please report it)");
    // Any error stops the send (sip_transport.c); the transaction fails as if
    // the transport had.
    return PJSIP_ENOCREDENTIAL;
}

// ---------------------------------------------------------------------------
// Log
// ---------------------------------------------------------------------------

void TrunkAuth::log(const std::string& line) {
    {
        std::lock_guard<std::mutex> lk(logMtx_);
        const auto now = std::chrono::steady_clock::now();
        if (!timerArmed_ && now - windowStart_ >= std::chrono::milliseconds(kWindowMs)) {
            windowStart_ = now;
            logged_ = 0;
        }
        if (logged_ >= kLogPerWindow) {
            ++unlogged_;
            if (!timerArmed_ && timer_.cb) {
                auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    windowStart_ + std::chrono::milliseconds(kWindowMs) - now).count();
                pj_time_val delay = {0, left > 0 ? static_cast<long>(left) : 0};
                pj_time_val_normalize(&delay);
                // pjsip's timer heap has a lock of its own; it never calls back into here
                // while it is held (the callback runs after the heap releases it).
                timerArmed_ = pjsip_endpt_schedule_timer(pjsua_get_pjsip_endpt(), &timer_,
                                                         &delay) == PJ_SUCCESS;
            }
            return;
        }
        ++logged_;
    }
    fprintf(stderr, "%s\n", line.c_str());
}

void TrunkAuth::onLogTimer(pj_timer_heap_t*, pj_timer_entry* e) {
    static_cast<TrunkAuth*>(e->user_data)->summary("in the last second");
}

void TrunkAuth::summary(const char* when) {
    unsigned n;
    {
        std::lock_guard<std::mutex> lk(logMtx_);
        n = unlogged_;
        unlogged_ = 0;
        timerArmed_ = false;
        windowStart_ = std::chrono::steady_clock::now();
        logged_ = 0;
    }
    if (n)
        fprintf(stderr, "[auth] %u more challenges decided or requests blocked %s, not logged "
                        "one by one\n", n, when);
}

void TrunkAuth::flushLog() { summary("before the gateway stopped"); }

}  // namespace teaport
