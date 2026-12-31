// SPDX-License-Identifier: GPL-2.0-or-later
//
// The source allowlist: SIP requests are accepted only from the trunk's
// addresses. Defence in depth: every inbound-signalling hole found so far (REFER dialling
// out, a SUBSCRIBE or a BYE challenge made to hand out the trunk credentials, scanners'
// INVITEs, a flood of MESSAGEs, Via maddr reflection) needs someone to reach the SIP port directly,
// and a request from an address that is not the trunk's never reaches any of that code.
//
// What it is not: authentication. It checks the UDP source address, and UDP source
// addresses can be forged. A request forged from a trunk address passes, exactly as it
// would without the filter; the answers go to the forged address (the trunk), not to
// the forger, with one exception this module closes: a top Via `maddr`, which would send
// every response to an address the sender chose (pjsip_get_response_addr, sip_util.c,
// ahead of received/rport). In enforce mode the maddr of an accepted
// request is cleared before any other module sees it, so its responses go to the packet's
// source (rport, else received and the sent-by port), and the forger never
// sees the To-tag it would need to go on. Log mode leaves maddr alone (it must change nothing). What a forger can still do blind is beyond any filter on
// source addresses: start a call whose SDP or Contact points at itself, for one.
//
// The allowlist. Two parts, both matched on the IP address alone (any port):
//   * the registrar's addresses: everything registrar_uri resolves to, learned when it
//     resolves. With a resolver (the default, registrar_failover.h) that is every address
//     of every SRV target of _sip._udp.<host>, not only the node we are registered on,
//     because a call or a BYE can come from any node of the cluster. Each REGISTER's
//     destination is learned too, which covers a gateway whose resolver hook did not
//     install. The registrar is re-resolved on every REGISTER (the resolver caches for at
//     most 10 s), so at the provider's 60 s grant the list is refreshed about once a
//     minute. A failed resolution changes nothing: the last good list stays. An address
//     that successful resolutions no longer return is dropped kLearnedTtlSec after it was
//     last seen, so a call in progress on a node that leaves DNS keeps its BYE, and a
//     cloud address the provider gives up is not trusted forever.
//   * `sip_source_allow`: addresses or CIDR networks from the conf, for nodes outside the
//     registrar's DNS (the provider's call-delivery SBCs, if they differ).
// Only the packet's own source address counts (pkt_info.src_addr, from recvfrom:
// sip_transport_udp.c). Nothing the sender writes (Via, its received/rport/maddr
// parameters, Contact, From) is looked at, and neither is pjsua's rewriting of our own
// Contact behind NAT, which changes what we advertise, not where requests come from.
// Neither this box's public address nor loopback is allowed implicitly.
//
// Requests only. A response is matched to a client transaction by its Via branch, which
// we chose at random (sip_transaction.c, the tsx layer at priority 16); one that matches
// nothing is dropped without an answer by pjsip itself ("dropped/unhandled by any
// modules", sip_endpoint.c endpt_on_rx_msg), so a stray response can neither create state
// nor be reflected. Filtering responses would add no protection and would put the
// trunk's registration at the mercy of the allowlist: a registrar that answers from an
// address its DNS does not list would break the REGISTER (and `teaport sip configure`'s
// test registration) in every mode. CRLF keep-alives never reach a module (they are
// skipped in pjsip_tpmgr_receive_packet, sip_transport.c), and pjsip answers
// nothing for UDP before the modules: a packet that does not parse or lacks a mandatory
// header is dropped there.
//
// Where. pjsip hands a received request to its modules in priority order, lowest first,
// until one takes it (pjsip_endpt_process_rx_data, sip_endpoint.c; the list is
// kept sorted at registration). This module is PJSIP_MOD_PRIORITY_TRANSPORT_LAYER
// - 2 = 6: ahead of pjsua's message logger (mod-pjsua-log, TRANSPORT_LAYER - 1 = 7,
// pjsua_core.c), of the transaction layer (PJSIP_MOD_PRIORITY_TSX_LAYER = 16,
// sip_module.h; mod_tsx_layer_on_rx_request, sip_transaction.c), of
// transfer_refusal.h (UA_PROXY_LAYER - 2 = 30), the dialog layer (32), the INVITE screen
// (APPLICATION - 1 = 63) and pjsua (64). So a well-formed request it drops leaves
// nothing anywhere: no transaction, no dialog, no INVITE-screen refusal memory, no call
// slot or media socket, no response (nothing to reflect to a Via maddr), and not even a
// line in pjsua's level-4 message trace; only this module's own rate-limited `[acl]`
// line. A packet pjsip cannot use never gets this far, from any source: one without a
// Call-ID, From, To, Via or CSeq is logged whole by pjsip at level 1 (endpt_on_rx_msg,
// sip_endpoint.c, From/To/Contact included, whatever log_level says), and one
// that does not parse gets a level-2 line (sip_transport.c). Nothing is sent
// for either, but their journal volume is pjsip's, not this module's, and the same as
// without the filter.
//
// Modes (sip_source_filter): enforce drops; log accepts everything as before and logs
// each (address, method) not on the allowlist once, so a rollout can learn the trunk's
// real addresses from live calls before it enforces; off neither checks nor logs a
// request. The list itself is kept in every mode, off included: the trunk credentials
// guard (trunk_auth.h) answers a challenge inside a call only when the call's INVITE came
// from, and the challenged request went to, an address on it (isTrunk). In off mode the module is
// registered for onTxRequest alone (where each REGISTER goes), and the list's own lines
// (allowlist now, the A-only warning) still appear. Each
// (address, method, verdict) gets one line, the first time, also for allowed addresses
// ("INVITE from ...: on the allowlist (registrar ...)"), which is what tells the rollout
// that real calls match. Lines name the source address:port and the method, never the
// From, To, Contact or anything else the sender wrote. Lines are budgeted so that one
// noisy source cannot hide another address's first line:
//   * an address's first line comes out of a budget of its own, kNewAddrPerWindow a
//     second, that nothing else draws on, and only for a standard method (below): an
//     invented method name never competes with a provider's first INVITE;
//   * further lines (other methods from an address already seen) come out of a second
//     budget, kMorePerWindow a second. The standard methods (INVITE, ACK, BYE, CANCEL,
//     OPTIONS and the other nine of RFC 3261 and its extensions) each get their line, so
//     a provider node's INVITE, ACK, BYE and CANCEL all show; any other method name gets
//     a line for at most kOtherMethodsPerAddr of them per address not on the allowlist:
//     a scanner that invents a method name for every request costs a few lines, not the
//     whole budget;
//   * whatever gets no line (repeats, the per-address cap, an exhausted budget) is
//     counted, and summed up kSummaryMs after the first count in one line that names the
//     busiest addresses and the addresses that had no line of their own, those that sent
//     an INVITE first.
// An (address, method) whose line did not fit in a budget gets it on a later request, so
// a provider's INVITE (retransmitted at 0.5, 1, 2, 4 ... s) gets its line within a second
// or two unless new addresses with standard methods keep arriving faster than
// kNewAddrPerWindow a second; then (a flood of INVITEs or OPTIONS from many, possibly
// forged, addresses) the summary is what names it, among its INVITE senders.
//
// Threads. Requests arrive on the SIP worker (threadCnt = 1), or on main while
// pjsua_destroy polls; resolutions complete on the SIP worker, or synchronously on
// whichever thread sends a REGISTER (main, for the first). Everything mutable is under
// mtx_, a leaf lock: nothing calls into pjsip while holding it. The static list and the
// mode are set before the transport exists and never change.
#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <pjsip.h>

#include "config.h"

namespace teaport {

class SourceAllowlist {
public:
    enum class Mode { kOff, kLog, kEnforce };

    // Lines of their own per window (see above); the rest are counted for the summary.
    static constexpr unsigned kNewAddrPerWindow = 5;  // an address's first line
    static constexpr unsigned kMorePerWindow = 5;     // its further lines
    static constexpr unsigned kOtherMethodsPerAddr = 3;  // non-standard names, not allowed
    static constexpr unsigned kWindowMs = 1000;
    // Addresses the summary names: the busiest, and those that had no line of their own.
    static constexpr unsigned kSummaryTop = 5;
    // The summary of what was counted, this long after the first count.
    static constexpr unsigned kSummaryMs = 60 * 1000;
    // (address, method, verdict) triples remembered as logged; forgotten all at once when
    // full (lines may then repeat, still within the budget).
    static constexpr size_t kMaxLogged = 1024;
    // Distinct addresses counted per summary (more are only counted, as "N+").
    static constexpr size_t kMaxSummaryAddrs = 1024;
    // Learned registrar addresses: at most this many (the least recently seen goes), and
    // each until this long after a successful resolution last returned it.
    static constexpr size_t kMaxLearned = 64;
    static constexpr unsigned kLearnedTtlSec = 24 * 3600;

    SourceAllowlist() = default;
    SourceAllowlist(const SourceAllowlist&) = delete;
    SourceAllowlist& operator=(const SourceAllowlist&) = delete;

    // After libInit, before the SIP transport exists: logs the mode and the allowlist and
    // registers the module (in off mode for onTxRequest only). False (logged) only when
    // the module could not be registered in enforce mode; otherwise that is a warning. One
    // per process. `learnedTtlMs`: 0, or a shorter learned-address lifetime (test hook).
    bool install(const Config& cfg, unsigned learnedTtlMs);

    // The registrar name `host` resolved to `a` (registrar_failover.h, any thread).
    void learnRegistrar(const std::string& host, const pjsip_server_addresses& a);

    // Whether `sa`'s IP address (any port) is on the allowlist, in every mode, off included
    // (the trunk credentials guard, trunk_auth.h, asks). `match`, if
    // given, gets what it matched ("registrar: <name>", "sip_source_allow <net>"). Any
    // thread; takes mtx_ (a leaf lock) and nothing else.
    bool isTrunk(const pj_sockaddr& sa, std::string* match = nullptr);

    // Logs what is counted but not summed up yet. From main, once pjsua is gone.
    void flushLog();

private:
    using Clock = std::chrono::steady_clock;

    struct Addr {
        int           family = 0;  // AF_INET / AF_INET6 (pj_AF_* are the same values)
        unsigned char bytes[16] = {};
        bool operator==(const Addr& o) const;
    };
    struct Learned {
        Addr              addr;
        std::string       text;  // the address, printed
        std::string       name;  // the SRV target (or host) it came from
        Clock::time_point seen;
    };

    static pj_bool_t onRxRequest(pjsip_rx_data* rdata);
    static pj_status_t onTxRequest(pjsip_tx_data* tdata);
    static void onSummaryTimer(void* self);

    pj_bool_t check(pjsip_rx_data* rdata);
    void learn(const std::vector<Learned>& found, const char* via);
    // learnRegistrar's A-only check (see there), under mtx_.
    std::string aOnlyWarningLocked(const std::string& host, const std::vector<Learned>& found);
    static bool toAddr(const pj_sockaddr& sa, Addr& out);
    // Under mtx_: the allowlist entry `a` matches ("registrar <name>", "sip_source_allow
    // <net>"), or empty.
    std::string matchLocked(const Addr& a) const;
    std::string describeLocked() const;
    void summary(const char* when);

    Mode               mode_ = Mode::kOff;
    bool               active_ = false;  // install() ran: the list is kept (any mode)
    std::vector<SourceNet> static_;  // sip_source_allow; fixed once installed
    std::string        regHost_;     // for the log only
    bool               registers_ = false;
    std::chrono::milliseconds learnedTtl_{std::chrono::seconds(kLearnedTtlSec)};

    std::mutex           mtx_;       // everything below
    std::vector<Learned> learned_;
    std::string          learnedSig_;   // what the last allowlist line showed
    bool                 aOnlyWarned_ = false;  // the A-only warning is out (until SRV again)
    Clock::time_point    windowStart_{};
    unsigned             windowNew_ = 0;        // first lines of addresses, this window
    unsigned             windowMore_ = 0;       // further lines, this window
    std::unordered_set<std::string> logged_;   // (address, verdict, method) with a line
    struct AddrLines {
        unsigned lines = 0;  // lines it had
        unsigned other = 0;  // of them, for a method name that is not a standard one
    };
    std::unordered_map<std::string, AddrLines> addrLines_;  // by (address, verdict)
    unsigned             counted_ = 0;          // not-allowed requests without a line
    struct Counted {
        unsigned count = 0;
        bool     hadLine = false;  // the address had a line of its own (this run)
        bool     invite = false;   // an INVITE of it went without a line
    };
    std::unordered_map<std::string, Counted> countedAddrs_;  // by printed address
    bool                 countedOverflow_ = false;  // more than kMaxSummaryAddrs addresses
    bool                 summaryArmed_ = false; // a summary timer is pending
};

}  // namespace teaport
