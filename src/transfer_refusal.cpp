// SPDX-License-Identifier: GPL-2.0-or-later
#include "transfer_refusal.h"

#include <chrono>
#include <cstdio>
#include <mutex>

#include <pjsua-lib/pjsua.h>

namespace teaport {

namespace {

using Clock = std::chrono::steady_clock;

// Lines per second; the rest are counted and summed up when the second is over.
constexpr unsigned kLogPerWindow = 5;
constexpr long kWindowMs = 1000;

// The module and its timer run on the SIP worker, or on main inside pjsua_destroy once
// the worker has stopped: one thread at a time, and the lock makes nothing rely on it.
std::mutex gLogMtx;
Clock::time_point gWindowStart{};
unsigned gLogged = 0;
unsigned gUnlogged = 0;
bool gTimerArmed = false;
pj_timer_entry gTimer{};  // cb == nullptr until the first summary is scheduled

void onLogTimer(pj_timer_heap_t*, pj_timer_entry*) {
    unsigned n;
    {
        std::lock_guard<std::mutex> lk(gLogMtx);
        n = gUnlogged;
        gUnlogged = 0;
        gTimerArmed = false;
        gWindowStart = Clock::now();
        gLogged = 0;
    }
    if (n)
        fprintf(stderr, "[xfer] %u more requests (call transfers, subscriptions) refused %d "
                        "in the last second, not logged one by one\n",
                n, kTransferRefusal);
}

// Printable ASCII only, and not too much of it: the sender chose the Call-ID.
std::string printable(const std::string& s) {
    std::string out;
    for (char c : s.substr(0, 96)) out += (c >= 0x20 && c < 0x7f) ? c : '?';
    if (s.size() > 96) out += "...";
    return out;
}

pj_bool_t onRxRequest(pjsip_rx_data* rdata) {
    static const pj_str_t kReplaces = {const_cast<char*>("Replaces"), 8};
    static const pj_str_t kReferTo = {const_cast<char*>("Refer-To"), 8};
    static const pj_str_t kReferToShort = {const_cast<char*>("r"), 1};
    const pjsip_msg* msg = rdata->msg_info.msg;
    const pjsip_method& method = msg->line.req.method;
    const char* what;
    const char* reasonText = "Forbidden (no call transfers)";
    bool target = false;
    // The same method test as pjsua's (pjsua_call_on_tsx_state_changed).
    if (pjsip_method_cmp(&method, pjsip_get_refer_method()) == 0) {
        what = "REFER";
        target = pjsip_msg_find_hdr_by_names(msg, &kReferTo, &kReferToShort, nullptr);
    } else if (method.id == PJSIP_INVITE_METHOD &&
               pjsip_msg_find_hdr_by_name(msg, &kReplaces, nullptr)) {
        what = "INVITE with Replaces";
    } else if (pjsip_method_cmp(&method, &pjsip_subscribe_method) == 0) {
        what = "SUBSCRIBE";
        reasonText = "Forbidden (no subscriptions)";
    } else if (pjsip_method_cmp(&method, &pjsip_message_method) == 0) {
        what = "MESSAGE";
        reasonText = "Forbidden (no messages)";
    } else if (pjsip_method_cmp(&method, pjsip_get_notify_method()) == 0) {
        what = "NOTIFY";
        reasonText = "Forbidden (no subscriptions)";
    } else {
        return PJ_FALSE;
    }
    // Statelessly (see transfer_refusal.h): one response per request received, nothing
    // kept, nothing retransmitted.
    pj_str_t reason = pj_str(const_cast<char*>(reasonText));
    pjsip_endpt_respond_stateless(pjsua_get_pjsip_endpt(), rdata, kTransferRefusal, &reason,
                                  nullptr, nullptr);
    std::string cid = "(none)";
    if (rdata->msg_info.cid)
        cid.assign(rdata->msg_info.cid->id.ptr,
                   static_cast<size_t>(rdata->msg_info.cid->id.slen));
    logTransferRefusal(what, cid, target);
    return PJ_TRUE;  // pjsua never sees it
}

pjsip_module gModule = {
    nullptr, nullptr,                                       // prev, next
    {const_cast<char*>("mod-teaport-no-transfer"), 23},     // name
    -1,                                                     // id
    // Ahead of the dialog layer, and of the INVITE screen's in-dialog module: what is
    // refused here costs nothing, so it does not count against that module's caps.
    PJSIP_MOD_PRIORITY_UA_PROXY_LAYER - 2,
    nullptr, nullptr, nullptr, nullptr,                     // load, start, stop, unload
    &onRxRequest,                                           // on_rx_request
    nullptr, nullptr, nullptr, nullptr,                     // rx_response, tx_*, tsx_state
};

}  // namespace

bool installTransferRefusal() {
    pj_status_t st = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &gModule);
    if (st != PJ_SUCCESS) {
        fprintf(stderr, "[xfer] could not register the transfer refusal module (%d)\n", st);
        return false;
    }
    return true;
}

void logTransferRefusal(const char* what, const std::string& callId, bool target) {
    {
        std::lock_guard<std::mutex> lk(gLogMtx);
        Clock::time_point now = Clock::now();
        if (!gTimerArmed && now - gWindowStart >= std::chrono::milliseconds(kWindowMs)) {
            gWindowStart = now;
            gLogged = 0;
        }
        if (gLogged >= kLogPerWindow) {
            ++gUnlogged;
            if (!gTimerArmed) {
                // Set up here, not at install: the backstops in TeaportCall log through
                // this too, and must work (not assert in pj_timer) without the module.
                if (!gTimer.cb) pj_timer_entry_init(&gTimer, 0, nullptr, &onLogTimer);
                auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    gWindowStart + std::chrono::milliseconds(kWindowMs) - now).count();
                pj_time_val delay = {0, left > 0 ? static_cast<long>(left) : 0};
                pj_time_val_normalize(&delay);
                gTimerArmed = pjsip_endpt_schedule_timer(pjsua_get_pjsip_endpt(), &gTimer,
                                                         &delay) == PJ_SUCCESS;
            }
            return;
        }
        ++gLogged;
    }
    fprintf(stderr, "[xfer] %s refused %d, Call-ID %s%s\n", what, kTransferRefusal,
            printable(callId).c_str(),
            target ? " (a transfer target was given, not followed)" : "");
}

void flushTransferRefusalLog() {
    unsigned n;
    {
        std::lock_guard<std::mutex> lk(gLogMtx);
        n = gUnlogged;
        gUnlogged = 0;
    }
    if (n)
        fprintf(stderr, "[xfer] %u more requests (call transfers, subscriptions, messages) refused %d "
                        "before shutdown, not logged one by one\n",
                n, kTransferRefusal);
}

}  // namespace teaport
