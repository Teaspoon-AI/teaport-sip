// SPDX-License-Identifier: GPL-2.0-or-later
//
// Registrar resolution and failover.
//
// Out of the box PJSIP resolves a registrar name with getaddrinfo(), A records only,
// unless a DNS resolver is configured on the endpoint. So a provider that publishes
// an SRV set (`_sip._udp.<domain>`) of several registrar nodes behind a name with a
// single A record can never be failed over: while the node behind that A record answers
// every REGISTER `503 / Retry-After: 120` for a day of maintenance, the trunk is down for
// a day, with the other SRV targets ready to accept it.
//
// Even with a resolver configured, PJSIP only moves to the next resolved address
// when a request cannot be SENT (no transport, socket error). A 503 or a timeout
// from the first SRV target does not move it: every retry re-resolves the same list
// in the same order and goes back to the node that just refused. This class adds the
// missing half of RFC 3263 section 4.3.
//
// REGISTER rate is the property it is built around. Providers rate-limit, and
// one that grants a 60 s binding already gets about 2.2 REGISTERs
// a minute (every refresh is a digest challenge plus the authenticated retry). In
// steady state nothing here adds a single REGISTER, and every failure path that
// reaches a node is bounded by a floor that grows while the failure lasts:
//
//   * DNS. A PJLIB-UTIL resolver is attached to the endpoint, so names resolve
//     NAPTR-less RFC 3263 style (SRV, falling back to A). Nameservers come from the
//     `nameserver` conf key or, by default, /etc/resolv.conf. If a DNS lookup fails,
//     the name is retried through getaddrinfo(), so a name only
//     /etc/hosts knows, or a broken nameserver entry, still resolves. /etc/resolv.conf is
//     read again before each lookup. The resolver caches nothing, and gives a silent
//     nameserver another try after 10 s (PJLIB-UTIL: 60 s each), so a failure is
//     never remembered past the next retry once DNS works again.
//
//   * Hold-off. A node that answers REGISTER with a node-level failure (408 timeout,
//     480, 500, 502, 503, 504) is held off for its Retry-After, clamped to 60..3600 s
//     (300 s without one). Mid-failover, a node that refuses outright (403, 404, ...)
//     is held off the same way. Held-off nodes sort behind the others in every
//     resolution of the registrar name; the list is re-ordered, never filtered.
//
//   * Stickiness. The node that last accepted the REGISTER goes first until it
//     fails, so refreshes stay on it rather than probing a primary that is still in
//     maintenance (and, were that primary silent, losing the binding to a 32 s
//     timeout on every probe). A restart starts from the SRV order again.
//
//   * Re-register, in rounds: each node gets at most one REGISTER per round.
//       - another node is neither held off nor tried this round: it gets the next
//         REGISTER after 1 s, then 2, 4 ... 30 s for the next one in the round;
//       - none is: the round is over, and the next one starts when the soonest
//         hold-off ends, but no sooner than 60 s after the last, doubling per round
//         (60, 120, 240, 300 s). At 300 s this is left to pjsua's own retry timer,
//         which stays armed underneath as the backstop. So a whole cluster that
//         answers 503 costs one REGISTER per node per round, however short its
//         Retry-After;
//       - the first failure with no Retry-After and no other node (a single-address
//         registrar): one quick retry after 2-10 s, as pjsua does.
//     pjsua's own quick first retry is pushed out to 300 s, because it ignores
//     Retry-After; the quick retry above replaces it wherever no Retry-After applies.
//     A failure that sent nothing is not part of any round: the
//     registrar name did not resolve (a local 502, no network yet after a boot, a DNS
//     outage), its lookup outlasted the transaction (408), or this machine had no route. No node was reached, so
//     there is no REGISTER rate to bound, only a lookup at the resolver. It gets the
//     quick retry the first time, then a flat 15-30 s (jittered) for as long as it
//     lasts, never sooner than a hold-off would allow (if that is pjsua's 300 s or
//     later, it is left to pjsua's timer), and counts toward neither the rounds nor
//     the failure streak: the first REGISTER that reaches a node is judged by the
//     rules above as if the outage never happened. pjsua's 300 s timer stays armed
//     underneath here too. This relies on the REGISTER observer to tell "sent" from
//     "not sent"; if it cannot be installed, failover is turned off altogether.
//
//   * Failed authentication (401/407 after the credentials were sent) never moves to
//     another node: the credentials are the same on every node, and cycling a bad
//     password through a cluster is how an SBC bans a client. Mid-failover the next
//     REGISTER waits for the held-off node, as above.
//
//   * Refusals (403, 404, 429 ..., and failed authentication) with nothing held off are
//     retried too, rarely: after 300 s or the Retry-After, doubling to 3600 s; after 3600 s
//     at once for a password that never worked. pjsua gives up on these, so that a
//     provider's passing fault kept the line down until someone restarted the gateway.
//
//   * Logging. The registrar's resolved addresses (`[dns]`), where each REGISTER went,
//     which node registered us, and the Warning / Retry-After of a failure
//     (`[registrar]`). None of these lines contains "[reg]": the teaport CLI reads
//     the newest `[reg]` line as the registration verdict.
//
// The binding is refreshed pjsua's default 5 s before it expires. A node that goes
// silent exactly at a refresh therefore costs up to ~30 s of registration (the 32 s
// REGISTER timeout, then 1 s to fail over); a node that answers 503 costs about 1 s.
// A bigger margin would shorten the first and, at a 60 s grant, multiply the steady
// REGISTER rate, so it is deliberately not used.
#pragma once

#include <pjsua2.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "config.h"

namespace teaport {

class RegistrarFailover {
public:
    RegistrarFailover() = default;
    RegistrarFailover(const RegistrarFailover&) = delete;
    RegistrarFailover& operator=(const RegistrarFailover&) = delete;

    // Called with every successful resolution of the registrar name (its host, as in
    // registrar_uri, lower case, and the addresses in DNS order), on whichever thread the
    // resolution completes, with no lock of this class held. Set it before install().
    // The source allowlist learns the trunk's addresses from it.
    using ResolvedHook = std::function<void(const std::string& host,
                                            const pjsip_server_addresses& addrs)>;
    void setResolvedHook(ResolvedHook hook) { resolvedHook_ = std::move(hook); }

    // After Endpoint::libInit(), before the account is created. Configures the DNS
    // resolver and installs the resolution hook and the REGISTER observer. Never
    // throws: on any error it logs and leaves PJSIP's default resolution in place.
    // `resolvConf`: where the system's nameservers are, unless `cfg` names others.
    void install(const Config& cfg, const std::string& resolvConf = "/etc/resolv.conf");

    // Account tweaks that go with failover; call on the AccountConfig before create().
    void configureAccount(pj::AccountConfig& accCfg) const;

    // Before the account is destroyed: no further re-REGISTERs are scheduled, a
    // pending one is cancelled, and one already running is waited out.
    void stop();

    // From TeaportAccount::onRegState, with the account's regIsActive and pjsua id
    // (re-REGISTERs are sent for that account).
    void onRegState(const pj::OnRegStateParam& prm, bool regIsActive, int pjsuaAccId);

private:
    using Clock = std::chrono::steady_clock;

    struct Address {
        std::string name;      // SRV target (or the queried host for A results)
        pj_sockaddr addr;      // IP and port
        unsigned    priority = 0;
        unsigned    weight   = 0;
    };
    struct Hold {
        pj_sockaddr       addr;
        Clock::time_point until;
        int               code;
    };
    // What to do with the re-REGISTER timer after a registration result.
    struct Plan {
        bool     schedule = false;  // false: cancel ours (pjsua's backstop may still run)
        unsigned delayMs  = 0;
    };

    // pjsip / pjsua C callbacks (the resolver and module ones carry no user data,
    // hence s_self).
    static void extResolve(pjsip_resolver_t* resolver, pj_pool_t* pool,
                           const pjsip_host_info* target, void* token,
                           pjsip_resolver_callback* cb);
    static void onResolved(pj_status_t status, void* token,
                           const pjsip_server_addresses* addr);
    static pj_status_t onTxRequest(pjsip_tx_data* tdata);
    static pj_status_t onModuleUnload();
    static void onTimer(void* userData);

    struct Nameservers {
        std::vector<std::string> hosts;
        std::vector<pj_uint16_t> ports;
        std::string              shown;  // for the log
    };
    static Nameservers parseNameservers(const std::vector<std::string>& entries,
                                        const std::string& source);
    bool applyNameservers(const Nameservers& ns, const std::string& source);
    void refreshNameservers();  // before each lookup
    void setupNameservers(const Config& cfg, const std::string& resolvConf,
                          pjsip_endpoint* endpt, pj_dns_resolver** out);
    void releaseResolvers();
    void reorder(const pj_str_t& host, pjsip_server_addresses& a);
    void noteRegisterSent(const pjsip_tx_data* tdata);
    void scheduleReregister(unsigned delayMs);
    void cancelReregister();

    // mtx_ held:
    Plan planRetryLocked(int code, int retryAfter, bool haveDest, const std::string& where,
                         Clock::time_point now);
    Plan moveOnLocked(int code, const std::string& why, int retryAfter, Clock::time_point now);
    Plan waitForHoldsLocked(int code, const char* why, Clock::time_point now);
    Plan quickRetryLocked(const char* why);
    Plan refusedRetryLocked(int code, int retryAfter);
    Plan unsentRetryLocked(int code, Clock::time_point now);
    unsigned holdLocked(const pj_sockaddr& a, int code, int retryAfter, Clock::time_point now);
    void purgeExpiredHoldsLocked(Clock::time_point now);
    const Hold* holdAtLocked(const pj_sockaddr& a, Clock::time_point at) const;
    bool isStickyLocked(const pj_sockaddr& a) const;
    bool isTriedLocked(const pj_sockaddr& a) const;
    int rankLocked(const pj_sockaddr& a, Clock::time_point at) const;
    bool orderBeforeLocked(const pj_sockaddr& x, const pj_sockaddr& y,
                           Clock::time_point at) const;
    const Address* nextTargetLocked(Clock::time_point at) const;
    std::string describeLocked(const pj_sockaddr& a) const;

    static RegistrarFailover* s_self;

    bool              enabled_   = false;   // reg_failover (and register = true)
    bool              installed_ = false;
    pj_pool_t*        pool_      = nullptr;  // released from the module's unload
    pjsip_resolver_t* dnsRes_    = nullptr;  // SRV/A over the configured nameservers
    pjsip_resolver_t* sysRes_    = nullptr;  // no DNS: getaddrinfo()
    pj_dns_resolver*  dns_       = nullptr;  // under dnsRes_; the endpoint's
    std::atomic<bool> haveNs_{false};        // dns_ has a nameserver to ask
    std::mutex               nsMtx_;         // the next three
    std::string              resolvConf_;    // empty: the nameservers are the conf's
    std::vector<std::string> nsEntries_;
    std::chrono::seconds     wallAhead_{0};  // the wall clock's lead on the steady one
    pjsip_ext_resolver extRes_{};
    pjsip_module      txMod_{};
    std::string       regHost_;              // registrar_uri host, lower case
    ResolvedHook      resolvedHook_;         // set before install(), then read-only

    std::mutex           mtx_;   // guards everything down to the timer members
    std::vector<Address> regAddrs_;          // last resolution of regHost_, DNS order
    std::string          regAddrsSig_;       // what was last logged for it
    std::string          lastFallbackLog_;   // last "DNS failed, getaddrinfo()" line
    std::vector<Hold>    holds_;
    bool                 haveSticky_ = false;
    pj_sockaddr          sticky_{};          // the node that last accepted the REGISTER
    bool                 haveRegDest_ = false;
    pj_sockaddr          regDest_{};         // where the last REGISTER was sent
    bool                 sentSinceResult_ = false;  // a REGISTER went out this attempt
    std::string          regDestLogged_;
    std::string          regViaLogged_;     // node of the last "registered via" line;
                                             // a failed result clears it, so a recovery logs
    unsigned             streak_ = 0;        // failed results since the last 2xx
    unsigned             refusals_ = 0;      // in a row: not counting other failures
    bool                 everRegistered_ = false;
    unsigned             rounds_ = 0;        // rounds ended since then
    unsigned             unsent_ = 0;        // failures in a row with no REGISTER sent
    bool                 noDigest_ = false;  // the last failure: no digest algorithm in common
    std::vector<pj_sockaddr> tried_;         // nodes that failed in the current round

    // Re-REGISTER timer: one pjsua_schedule_timer2() per schedule, tagged with a
    // generation. Scheduling or cancelling bumps timerGen_, so a timer that fires
    // after being superseded sees a stale tag and does nothing; no timer entry is
    // ever reused while it may still be in the heap. callMtx_ is held while a fired
    // timer runs, so stop() can wait it out.
    std::mutex        timerMtx_;
    std::mutex        callMtx_;
    std::uint64_t     timerGen_ = 0;
    bool              timerPending_ = false;
    std::atomic<bool> stopping_{false};
    std::atomic<int>  accId_{-1};
};

}  // namespace teaport
