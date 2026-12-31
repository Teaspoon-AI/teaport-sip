// SPDX-License-Identifier: GPL-2.0-or-later
#include "registrar_failover.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "log_text.h"

namespace teaport {

RegistrarFailover* RegistrarFailover::s_self = nullptr;

namespace {

// Failures that say "this node, not this request": RFC 3263 4.3 names 503 and a
// timeout; the rest are the other transient codes pjsua itself retries on.
bool isNodeFailure(int code) {
    return code == PJSIP_SC_REQUEST_TIMEOUT || code == PJSIP_SC_TEMPORARILY_UNAVAILABLE ||
           code == PJSIP_SC_INTERNAL_SERVER_ERROR || code == PJSIP_SC_BAD_GATEWAY ||
           code == PJSIP_SC_SERVICE_UNAVAILABLE || code == PJSIP_SC_SERVER_TIMEOUT;
}

// The codes pjsua's own retry timer (schedule_reregistration) re-arms on.
bool pjsuaRetries(int code) { return isNodeFailure(code) || code / 100 == 6; }

bool isAuthFailure(int code) {
    return code == PJSIP_SC_UNAUTHORIZED || code == PJSIP_SC_PROXY_AUTHENTICATION_REQUIRED;
}

// Every constant here bounds the REGISTER rate; see the header.
constexpr unsigned kHoldMinSec       = 60;    // floor on any hold-off, Retry-After or not
constexpr unsigned kHoldDefaultSec   = 300;   // hold-off without a Retry-After
constexpr unsigned kHoldMaxSec       = 3600;  // cap on a Retry-After we honour
constexpr unsigned kFailoverGapMaxSec = 30;   // 1, 2, 4 ... 30 s between failovers
constexpr unsigned kRoundMinSec      = 60;    // 60, 120, 240, 300 s between rounds
constexpr unsigned kPjsuaRetrySec    = 300;   // pjsua's retryIntervalSec (the backstop)
constexpr unsigned kQuickRetryMinMs  = 2000;  // the one quick retry: 2-10 s
constexpr unsigned kQuickRetrySpanMs = 8000;
// Nothing sent (the name did not resolve): 15-30 s, flat for as long as it lasts.
// Jittered so that appliances coming back from the same outage do not register in step.
constexpr unsigned kUnsentRetryMinMs  = 15000;
constexpr unsigned kUnsentRetrySpanMs = 15000;
// A refusal (403, a wrong password): 300, 600 ... 3600 s, and up to a tenth more.
constexpr unsigned kRefusedMinSec = 300;
constexpr unsigned kRefusedMaxSec = 3600;
// The PJLIB-UTIL resolver skips a nameserver that went silent for 60 s. That would outlast
// a 15 s retry, so a REGISTER after DNS came back could still fail: capped below the retry
// interval. Its cache is off: it would keep a failed answer as long, and by the wall clock,
// so that a clock set back froze every answer. That costs a few lookups for each REGISTER.
constexpr unsigned kDnsBadNsSec = 10;
static_assert(kDnsBadNsSec * 1000 < kUnsentRetryMinMs,
              "a stale DNS failure must not outlive the flat retry interval");

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string pjToStd(const pj_str_t& s) { return std::string(s.ptr, static_cast<size_t>(s.slen)); }

std::string addrStr(const pj_sockaddr& a) {
    char buf[PJ_INET6_ADDRSTRLEN + 10];
    pj_sockaddr_print(&a, buf, sizeof(buf), 3);  // with port
    return buf;
}

bool isIpLiteral(const std::string& s, bool* v6 = nullptr) {
    // pj_inet_pton only: pj_sockaddr_parse() would getaddrinfo() anything else.
    pj_str_t ps = pj_str(const_cast<char*>(s.c_str()));
    pj_in_addr a4;
    pj_in6_addr a6;
    if (pj_inet_pton(pj_AF_INET(), &ps, &a4) == PJ_SUCCESS) {
        if (v6) *v6 = false;
        return true;
    }
    if (pj_inet_pton(pj_AF_INET6(), &ps, &a6) == PJ_SUCCESS) {
        if (v6) *v6 = true;
        return true;
    }
    return false;
}

// "IP" or "IP:port" (IPv6 "[addr]" / "[addr]:port" is recognised so it can be
// reported as unsupported); never a name, never an empty port.
bool parseNameserver(const std::string& in, std::string& host, pj_uint16_t& port, bool& v6) {
    std::string h = in, p;
    bool havePort = false;
    if (!h.empty() && h[0] == '[') {
        size_t close = h.find(']');
        if (close == std::string::npos) return false;
        std::string rest = h.substr(close + 1);
        h = h.substr(1, close - 1);
        if (!rest.empty()) {
            if (rest[0] != ':') return false;
            p = rest.substr(1);
            havePort = true;
        }
    } else if (std::count(h.begin(), h.end(), ':') == 1) {
        size_t c = h.find(':');
        p = h.substr(c + 1);
        h = h.substr(0, c);
        havePort = true;
    }
    if (!isIpLiteral(h, &v6)) return false;
    unsigned long n = 53;
    if (havePort) {
        if (p.empty() || p.size() > 5 || p.find_first_not_of("0123456789") != std::string::npos)
            return false;
        n = std::stoul(p);
        if (n == 0 || n > 65535) return false;
    }
    host = h;
    port = static_cast<pj_uint16_t>(n);
    return true;
}

std::vector<std::string> readResolvConf(const char* path) {
    std::vector<std::string> out;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        size_t c = line.find_first_of("#;");
        if (c != std::string::npos) line.resize(c);
        std::istringstream ss(line);
        std::string kw, val;
        if (ss >> kw >> val && kw == "nameserver") out.push_back(val);
    }
    return out;
}

// Whole seconds from `now` to `until`, rounded up; 0 if it has passed.
unsigned secondsUntil(std::chrono::steady_clock::time_point until,
                      std::chrono::steady_clock::time_point now) {
    if (until <= now) return 0;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count();
    return static_cast<unsigned>((ms + 999) / 1000);
}

// Per-resolution state, allocated from the pool pjsip hands the resolver (it lives
// until the caller's callback has run).
struct ResolveJob {
    void*                    token;
    pjsip_resolver_callback* cb;
    pj_pool_t*               pool;
    pjsip_host_info          target;
    bool                     viaSystem;  // already on the getaddrinfo() path
};

}  // namespace

// ---------------------------------------------------------------------------
// Setup and teardown
// ---------------------------------------------------------------------------

void RegistrarFailover::install(const Config& cfg, const std::string& resolvConf) {
    // Anything that fails here leaves PJSIP resolving on its own (getaddrinfo, no
    // failover), which is how the gateway behaved before; it never stops startup.
    auto giveUp = [this](const char* what) {
        fprintf(stderr, "[registrar] WARNING: %s; the registrar resolves with "
                        "getaddrinfo() and there is no failover\n", what);
        enabled_ = false;
        releaseResolvers();
    };
    pjsip_endpoint* endpt = pjsua_get_pjsip_endpt();
    pool_ = pjsip_endpt_create_pool(endpt, "regfailover", 1024, 1024);
    if (!pool_) return giveUp("no pool for the resolver hook");

    enabled_ = cfg.doRegister && cfg.regFailover;

    if (cfg.doRegister && !cfg.registrarUri.empty()) {
        std::vector<char> buf(cfg.registrarUri.begin(), cfg.registrarUri.end());
        buf.push_back('\0');
        pjsip_uri* uri = pjsip_parse_uri(pool_, buf.data(), buf.size() - 1, 0);
        if (uri && (PJSIP_URI_SCHEME_IS_SIP(uri) || PJSIP_URI_SCHEME_IS_SIPS(uri))) {
            auto* sip = static_cast<pjsip_sip_uri*>(pjsip_uri_get_uri(uri));
            regHost_ = lower(pjToStd(sip->host));
        }
    }

    if (pjsip_resolver_create(pool_, &sysRes_) != PJ_SUCCESS)
        return giveUp("resolver hook not created");

    pj_dns_resolver* dns = nullptr;
    setupNameservers(cfg, resolvConf, endpt, &dns);

    // Every SIP resolution now goes through extResolve(), which runs PJSIP's own
    // resolver (dnsRes_ or sysRes_) and re-orders the registrar's addresses.
    // set_ext_resolver() would destroy a DNS resolver already on the endpoint, so it
    // goes first; the DNS resolver is then ALSO handed to the endpoint (pjsip_resolve()
    // consults ext_res before it, so it is never used from there) purely so the
    // endpoint owns its lifetime: it is destroyed with the endpoint, after the
    // un-REGISTER that libDestroy() waits for, with its socket in a live ioqueue.
    s_self = this;
    extRes_.resolve = &RegistrarFailover::extResolve;
    if (pjsip_endpt_set_ext_resolver(endpt, &extRes_) != PJ_SUCCESS) {
        if (dns) pj_dns_resolver_destroy(dns, PJ_FALSE);
        return giveUp("resolver hook not installed");
    }
    if (dns) pjsip_endpt_set_resolver(endpt, dns);

    // The module observes outgoing REGISTERs and, when the endpoint is destroyed,
    // releases this class's pool and resolver objects (onModuleUnload).
    txMod_.name = pj_str(const_cast<char*>("mod-teaport-registrar"));
    txMod_.id = -1;
    txMod_.priority = PJSIP_MOD_PRIORITY_APPLICATION;
    txMod_.on_tx_request = &RegistrarFailover::onTxRequest;
    txMod_.unload = &RegistrarFailover::onModuleUnload;
    const bool wanted = enabled_;
    if (pjsip_endpt_register_module(endpt, &txMod_) != PJ_SUCCESS) {
        // Without the observer no REGISTER is ever seen to leave, so every failure
        // would look like one that sent nothing and take the flat 15-30 s retry: to the
        // same node, past its Retry-After, never failing over. Turn failover off and
        // leave retries to pjsua, which is what reg_failover = false does.
        enabled_ = false;
        if (wanted)
            fprintf(stderr, "[registrar] WARNING: REGISTER observer not installed, so "
                            "failover cannot tell which node answered; failover is OFF "
                            "and pjsua retries on its own\n");
    }

    installed_ = true;
    if (!cfg.doRegister) return;
    if (!enabled_ && wanted) return;  // said so above
    if (enabled_) {
        fprintf(stderr,
                "[registrar] failover on for %s: a node answering 408/480/5xx is held "
                "off for its Retry-After (%u-%u s, %u s without one) and the next "
                "address is tried\n",
                regHost_.empty() ? cfg.registrarUri.c_str() : regHost_.c_str(),
                kHoldMinSec, kHoldMaxSec, kHoldDefaultSec);
    } else {
        fprintf(stderr, "[registrar] failover off (reg_failover = false)\n");
    }
}

RegistrarFailover::Nameservers RegistrarFailover::parseNameservers(
    const std::vector<std::string>& entries, const std::string& source) {
    Nameservers out;
    for (const auto& e : entries) {
        std::string h;
        pj_uint16_t port = 0;
        bool v6 = false;
        if (!parseNameserver(e, h, port, v6)) {
            fprintf(stderr, "[dns] ignoring nameserver '%s' (%s): not an IPv4 address[:port]\n",
                    e.c_str(), source.c_str());
            continue;
        }
#if !defined(PJ_HAS_IPV6) || PJ_HAS_IPV6 == 0
        if (v6) {  // pj_dns_resolver_set_ns() would reject the whole list over it
            fprintf(stderr, "[dns] ignoring nameserver '%s' (%s): pjproject is built "
                            "without IPv6\n", e.c_str(), source.c_str());
            continue;
        }
#endif
        out.hosts.push_back(h);
        out.ports.push_back(port);
        out.shown += (out.shown.empty() ? "" : ", ") + (v6 ? "[" + h + "]" : h) + ":" +
                     std::to_string(port);
        if (out.hosts.size() == PJ_DNS_RESOLVER_MAX_NS) break;
    }
    return out;
}

bool RegistrarFailover::applyNameservers(const Nameservers& ns, const std::string& source) {
    pj_status_t st = PJ_SUCCESS;
    if (!ns.hosts.empty()) {
        std::vector<pj_str_t> names;
        for (auto& h : ns.hosts) names.push_back(pj_str(const_cast<char*>(h.c_str())));
        st = pj_dns_resolver_set_ns(dns_, static_cast<unsigned>(names.size()), names.data(),
                                    ns.ports.data());
    }
    haveNs_.store(st == PJ_SUCCESS && !ns.hosts.empty());
    if (st != PJ_SUCCESS) {
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(st, err, sizeof(err));
        fprintf(stderr, "[dns] nameservers (%s) not usable (%s): names resolve with "
                        "getaddrinfo()\n", source.c_str(), err);
        return false;
    }
    if (ns.hosts.empty())
        fprintf(stderr, "[dns] no usable nameserver in %s: names resolve with getaddrinfo() "
                        "(A records only: no SRV, so no registrar failover across nodes)\n",
                source.c_str());
    else
        fprintf(stderr, "[dns] nameservers (%s): %s\n", source.c_str(), ns.shown.c_str());
    return true;
}

void RegistrarFailover::refreshNameservers() {
    // One thread at a time, and never wait: this can run inside a resolver callback.
    std::unique_lock<std::mutex> lk(nsMtx_, std::try_to_lock);
    if (!lk.owns_lock() || !dns_) return;

    // PJLIB-UTIL times a silent nameserver's exclusion by the wall clock: set back (NTP on a
    // board without a battery clock), it would shun the nameserver for as long as the step.
    const auto ahead = std::chrono::system_clock::now().time_since_epoch() -
                       Clock::now().time_since_epoch();
    if (ahead < wallAhead_ - std::chrono::seconds(5)) {
        fprintf(stderr, "[dns] the clock was set back: trying every nameserver again\n");
        pj_dns_resolver_reset_ns_state(dns_);
    }
    wallAhead_ = std::chrono::duration_cast<std::chrono::seconds>(ahead);

    // The system's list changes with the network, and may be empty until there is one (a boot
    // before the router's, after a power cut).
    if (resolvConf_.empty()) return;
    std::vector<std::string> entries = readResolvConf(resolvConf_.c_str());
    if (entries == nsEntries_) return;
    nsEntries_ = std::move(entries);
    fprintf(stderr, "[dns] %s has changed\n", resolvConf_.c_str());
    applyNameservers(parseNameservers(nsEntries_, resolvConf_), resolvConf_);
}

void RegistrarFailover::setupNameservers(const Config& cfg, const std::string& resolvConf,
                                         pjsip_endpoint* endpt, pj_dns_resolver** out) {
    std::string source = resolvConf;
    bool none = false;
    if (!cfg.nameservers.empty()) {
        source = "conf";
        for (const auto& e : cfg.nameservers) {
            std::string l = lower(e);
            if (l == "none" || l == "off")
                none = true;
            else
                nsEntries_.push_back(e);
        }
    } else {
        resolvConf_ = resolvConf;  // read again before each lookup
        nsEntries_ = readResolvConf(resolvConf_.c_str());
    }
    if (none && !nsEntries_.empty()) {
        // Contradictory: say so rather than silently drop either half. The addresses
        // win because they are the more specific instruction, and DNS failures fall
        // back to getaddrinfo() anyway.
        fprintf(stderr, "[dns] WARNING: nameserver lists 'none' together with addresses; "
                        "ignoring 'none'. Use 'nameserver = none' on its own to turn "
                        "DNS off\n");
    } else if (none) {
        fprintf(stderr, "[dns] nameserver = none: names resolve with getaddrinfo() "
                        "(A records only: no SRV, so no registrar failover across nodes)\n");
        return;
    }

    // Created even without a nameserver: /etc/resolv.conf may name one later.
    pj_status_t st = pjsip_endpt_create_resolver(endpt, &dns_);
    if (st == PJ_SUCCESS) {
        pj_dns_settings ds;
        st = pj_dns_resolver_get_settings(dns_, &ds);
        if (st == PJ_SUCCESS) {
            ds.cache_max_ttl = 0;
            ds.bad_ns_ttl = std::min(ds.bad_ns_ttl, kDnsBadNsSec);
            st = pj_dns_resolver_set_settings(dns_, &ds);
        }
        if (st == PJ_SUCCESS) st = pjsip_resolver_create(pool_, &dnsRes_);
        if (st == PJ_SUCCESS) st = pjsip_resolver_set_resolver(dnsRes_, dns_);
    }
    if (st != PJ_SUCCESS) {
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(st, err, sizeof(err));
        fprintf(stderr, "[dns] DNS resolver not started (%s): names resolve with "
                        "getaddrinfo()\n", err);
        if (dnsRes_) {
            pjsip_resolver_set_resolver(dnsRes_, nullptr);
            pjsip_resolver_destroy(dnsRes_);
            dnsRes_ = nullptr;
        }
        if (dns_) pj_dns_resolver_destroy(dns_, PJ_FALSE);
        dns_ = nullptr;
        return;
    }
    applyNameservers(parseNameservers(nsEntries_, source), source);
    wallAhead_ = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch() - Clock::now().time_since_epoch());
    *out = dns_;
}

void RegistrarFailover::releaseResolvers() {
    // dnsRes_ only borrows the pj_dns_resolver the endpoint owns (and destroys, right
    // after unloading the modules): detach it first, or it is destroyed twice.
    dns_ = nullptr;
    if (dnsRes_) {
        pjsip_resolver_set_resolver(dnsRes_, nullptr);
        pjsip_resolver_destroy(dnsRes_);
        dnsRes_ = nullptr;
    }
    if (sysRes_) {
        pjsip_resolver_destroy(sysRes_);
        sysRes_ = nullptr;
    }
    if (pool_) {
        pj_pool_release(pool_);
        pool_ = nullptr;
    }
}

pj_status_t RegistrarFailover::onModuleUnload() {
    // pjsip_endpt_destroy(): worker threads are joined and the transports are about
    // to go, so no further resolution can start; the endpoint's DNS resolver is
    // destroyed next, without callbacks, so none that is in flight can land here.
    if (s_self) s_self->releaseResolvers();
    return PJ_SUCCESS;
}

void RegistrarFailover::configureAccount(pj::AccountConfig& accCfg) const {
    if (!enabled_) return;
    // pjsua's own retry after a failed REGISTER comes 0-10 s after the FIRST failure,
    // then every retryIntervalSec (300 s), and it ignores Retry-After: it would
    // re-ask a node that has just said "maintenance, come back in 120 s". Push that
    // first retry out to the regular interval, which leaves pjsua's timer as a plain
    // 300 s backstop; onRegState() does the quick retry itself where no Retry-After
    // applies. The refresh margin (delayBeforeRefreshSec) is deliberately left at
    // pjsua's 5 s: see the header.
    accCfg.regConfig.firstRetryIntervalSec = accCfg.regConfig.retryIntervalSec;
}

void RegistrarFailover::stop() {
    stopping_.store(true);
    cancelReregister();
    std::lock_guard<std::mutex> running(callMtx_);  // wait out an in-flight onTimer()
    accId_.store(-1);
}

// ---------------------------------------------------------------------------
// Resolution hook
// ---------------------------------------------------------------------------

void RegistrarFailover::extResolve(pjsip_resolver_t* /*resolver*/, pj_pool_t* pool,
                                   const pjsip_host_info* target, void* token,
                                   pjsip_resolver_callback* cb) {
    RegistrarFailover* self = s_self;
    if (!self || (!self->dnsRes_ && !self->sysRes_)) {  // after onModuleUnload()
        (*cb)(PJ_EINVALIDOP, token, nullptr);
        return;
    }
    self->refreshNameservers();
    auto* job = PJ_POOL_ZALLOC_T(pool, ResolveJob);
    job->token = token;
    job->cb = cb;
    job->pool = pool;
    job->target = *target;
    pj_strdup(pool, &job->target.addr.host, &target->addr.host);
    job->viaSystem = !self->dnsRes_ || !self->haveNs_.load();
    pjsip_resolve(job->viaSystem ? self->sysRes_ : self->dnsRes_, pool, &job->target, job,
                  &RegistrarFailover::onResolved);
}

void RegistrarFailover::onResolved(pj_status_t status, void* token,
                                   const pjsip_server_addresses* addr) {
    auto* job = static_cast<ResolveJob*>(token);
    RegistrarFailover* self = s_self;
    // A caller's words, when it is the host of its Contact or Record-Route.
    const pj_str_t& host = job->target.addr.host;

    if ((status != PJ_SUCCESS || !addr || addr->count == 0) && !job->viaSystem &&
        self->sysRes_) {
        // The DNS path failed (NXDOMAIN, SERVFAIL, nameserver unreachable). Try the
        // system resolver, i.e. plain getaddrinfo(): covers a
        // name only /etc/hosts knows and a nameserver entry that is simply wrong.
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(status, err, sizeof(err));
        std::string line = "[dns] " + logWord(host, 255) + ": DNS lookup failed (" + err +
                           "); trying getaddrinfo()";
        {
            // Once per host and reason, not on every REGISTER refresh.
            std::lock_guard<std::mutex> lk(self->mtx_);
            if (line != self->lastFallbackLog_) {
                self->lastFallbackLog_ = line;
                fprintf(stderr, "%s\n", line.c_str());
            }
        }
        job->viaSystem = true;
        pjsip_resolve(self->sysRes_, job->pool, &job->target, job,
                      &RegistrarFailover::onResolved);
        return;
    }
    if (status != PJ_SUCCESS || !addr) {
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(status, err, sizeof(err));
        fprintf(stderr, "[dns] %s: could not be resolved (%s)\n",
                logWord(host, 255).c_str(), err);
        (*job->cb)(status, job->token, addr);
        return;
    }
    pjsip_server_addresses ordered = *addr;
    self->reorder(host, ordered);
    (*job->cb)(PJ_SUCCESS, job->token, &ordered);
}

void RegistrarFailover::reorder(const pj_str_t& host, pjsip_server_addresses& a) {
    // Only the registrar's name: nothing else the gateway resolves is re-ordered.
    if (regHost_.empty() || lower(pjToStd(host)) != regHost_) return;

    // Before mtx_: the hook takes a lock of its own and must never be nested in ours.
    if (resolvedHook_ && a.count) resolvedHook_(regHost_, a);

    std::lock_guard<std::mutex> lk(mtx_);
    const auto now = Clock::now();
    purgeExpiredHoldsLocked(now);

    regAddrs_.clear();
    for (unsigned i = 0; i < a.count; ++i) {
        Address r;
        r.name = logText(a.entry[i].name, 255);  // from DNS, and only ever logged
        r.addr = a.entry[i].addr;
        r.priority = a.entry[i].priority;
        r.weight = a.entry[i].weight;
        regAddrs_.push_back(r);
    }

    // The node that last accepted us first, then the rest in DNS (SRV priority and
    // weight) order, then the held-off ones, soonest back first. PJSIP sends to
    // entry 0, and moves down the list on its own only when a send fails outright.
    if (enabled_) {
        std::stable_sort(a.entry, a.entry + a.count,
                         [this, now](const pjsip_server_address_record& x,
                                     const pjsip_server_address_record& y) {
                             return orderBeforeLocked(x.addr, y.addr, now);
                         });
    }

    // Log the registrar's addresses when they, or their state, change.
    std::string sig;
    std::vector<std::string> keys;
    for (unsigned i = 0; i < a.count; ++i) {
        const Hold* h = holdAtLocked(a.entry[i].addr, now);
        keys.push_back(addrStr(a.entry[i].addr) + "|" + pjToStd(a.entry[i].name) + "|" +
                       std::to_string(a.entry[i].priority) + "|" +
                       std::to_string(a.entry[i].weight) + (h ? "|held" : "") +
                       (enabled_ && isStickyLocked(a.entry[i].addr) ? "|sticky" : "") +
                       (enabled_ && isTriedLocked(a.entry[i].addr) ? "|tried" : ""));
    }
    std::sort(keys.begin(), keys.end());
    for (const auto& k : keys) sig += k + ";";
    if (sig == regAddrsSig_) return;
    regAddrsSig_ = sig;

    fprintf(stderr, "[dns] registrar %s -> %u address%s, in the order REGISTER uses them:\n",
            regHost_.c_str(), a.count, a.count == 1 ? "" : "es");
    for (unsigned i = 0; i < a.count; ++i) {
        const auto& e = a.entry[i];
        std::string note;
        if (const Hold* h = holdAtLocked(e.addr, now)) {
            note = "  (held off " + std::to_string(secondsUntil(h->until, now)) +
                   " s after " + std::to_string(h->code) + ")";
        } else if (enabled_ && isTriedLocked(e.addr)) {
            note = "  (failed earlier this round)";
        } else if (enabled_ && isStickyLocked(e.addr)) {
            note = "  (registered here)";
        }
        fprintf(stderr, "[dns]   %u. %s %s priority=%u weight=%u%s\n", i + 1,
                logText(e.name, 255).c_str(), addrStr(e.addr).c_str(),
                e.priority, e.weight, note.c_str());
    }
}

// ---------------------------------------------------------------------------
// REGISTER observer
// ---------------------------------------------------------------------------

pj_status_t RegistrarFailover::onTxRequest(pjsip_tx_data* tdata) {
    if (s_self && tdata->msg && tdata->msg->type == PJSIP_REQUEST_MSG &&
        tdata->msg->line.req.method.id == PJSIP_REGISTER_METHOD) {
        s_self->noteRegisterSent(tdata);
    }
    return PJ_SUCCESS;
}

void RegistrarFailover::noteRegisterSent(const pjsip_tx_data* tdata) {
    std::lock_guard<std::mutex> lk(mtx_);
    regDest_ = tdata->tp_info.dst_addr;
    haveRegDest_ = true;
    sentSinceResult_ = true;
    std::string where = describeLocked(regDest_);
    if (where != regDestLogged_) {  // retransmissions and the auth re-send repeat it
        regDestLogged_ = where;
        fprintf(stderr, "[registrar] REGISTER -> %s\n", where.c_str());
    }
}

// ---------------------------------------------------------------------------
// Registration results
// ---------------------------------------------------------------------------

void RegistrarFailover::onRegState(const pj::OnRegStateParam& prm, bool regIsActive,
                                   int pjsuaAccId) {
    if (!installed_) return;
    // Taken from here rather than after Account::create(): on a fast link the first
    // REGISTER's result can arrive before create() has even returned.
    if (!stopping_.load()) accId_.store(pjsuaAccId);
    const int code = prm.code;

    // Valid only for the duration of this callback.
    auto* rd = static_cast<pjsip_rx_data*>(prm.rdata.pjRxData);
    int retryAfter = -1;
    std::string warning;
    if (rd && rd->msg_info.msg) {
        auto* ra = static_cast<pjsip_retry_after_hdr*>(
            pjsip_msg_find_hdr(rd->msg_info.msg, PJSIP_H_RETRY_AFTER, nullptr));
        if (ra) retryAfter = std::max<int>(ra->ivalue, 0);
        const pj_str_t kWarning = {const_cast<char*>("Warning"), 7};
        auto* w = static_cast<pjsip_generic_string_hdr*>(
            pjsip_msg_find_hdr_by_name(rd->msg_info.msg, &kWarning, nullptr));
        if (w) warning = logText(w->hvalue, 256);
    }

    const bool noDigest = prm.status == PJSIP_EINVALIDALGORITHM;
    if (noDigest)  // the 401 says nothing about the password, then
        fprintf(stderr, "[registrar] the registrar offers no digest algorithm this gateway "
                        "supports (MD5, SHA-256)\n");

    Plan plan;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        const auto now = Clock::now();
        purgeExpiredHoldsLocked(now);
        // A result is attributed to a node only if a REGISTER actually went out in
        // this attempt: a DNS lookup that stalls past the 32 s transaction timeout
        // ends in a 408 without anything being sent, and must not hold off whichever
        // node took the previous REGISTER. Nor must an error of this machine's own (no
        // route, no network): no answer, and not the 408 of one that went out unanswered.
        const bool haveDest = sentSinceResult_ && haveRegDest_ &&
                              (rd || code == PJSIP_SC_REQUEST_TIMEOUT);
        sentSinceResult_ = false;
        const std::string where = haveDest ? describeLocked(regDest_) : std::string();

        // Accepted, but for no time at all (Expires: 0): pjsua takes it for the end of the
        // registration and would leave it there. Here it is a refusal.
        const bool noBinding = code / 100 == 2 && !regIsActive;
        if (noBinding && stopping_.load()) return;  // our un-REGISTER completing
        if (code / 100 == 2) everRegistered_ = true;

        if (code / 100 == 2 && !noBinding) {
            streak_ = 0;
            refusals_ = 0;
            if (enabled_) {
                rounds_ = 0;
                unsent_ = 0;
                tried_.clear();
                if (haveDest) {
                    holds_.erase(std::remove_if(holds_.begin(), holds_.end(),
                                                [this](const Hold& h) {
                                                    return pj_sockaddr_cmp(&h.addr,
                                                                           &regDest_) == 0;
                                                }),
                                 holds_.end());
                    sticky_ = regDest_;
                    haveSticky_ = true;
                }
            }
            // Once per node, not per refresh: at a 60 s grant the refresh would repeat it
            // every minute. It logs again when the node changes, and on the first success
            // after any failure (the else branch clears it), so a recovery stays visible.
            if (haveDest && where != regViaLogged_) {
                regViaLogged_ = where;
                fprintf(stderr, "[registrar] registered via %s\n", where.c_str());
            }
        } else {
            regViaLogged_.clear();
            // The response detail pjsua's own line leaves out: which node, and why.
            std::string detail = std::to_string(code) + " " + logText(prm.reason);
            if (!where.empty()) detail += " from " + where;
            if (noBinding) detail += ", but it grants no registration";
            if (retryAfter >= 0) detail += "; Retry-After: " + std::to_string(retryAfter);
            if (!warning.empty()) detail += "; Warning: " + warning;
            fprintf(stderr, "[registrar] %s\n", detail.c_str());

            if (stopping_.load()) return;
            noDigest_ = noDigest;
            if (enabled_) {
                plan = planRetryLocked(code, retryAfter, haveDest, where, now);
            } else if (pjsuaRetries(code)) {
                refusals_ = 0;  // and pjsua's own retry timer is armed
            } else {
                plan = refusedRetryLocked(code, retryAfter);
            }
        }
    }

    // Every result supersedes whatever re-REGISTER was pending.
    if (plan.schedule)
        scheduleReregister(plan.delayMs);
    else
        cancelReregister();
}

RegistrarFailover::Plan RegistrarFailover::planRetryLocked(int code, int retryAfter,
                                                           bool haveDest,
                                                           const std::string& where,
                                                           Clock::time_point now) {
    // Transient, but no node to blame: nothing was sent. The registrar name did not
    // resolve (a local 502 PJ_ERESOLVE: no network yet after a boot, a resolver or
    // upstream DNS outage), or the lookup outlasted the transaction (408). No REGISTER
    // reached anyone, so there is no rate to protect: retry on a short flat interval,
    // outside the rounds, and leave streak_ and rounds_ alone. The first REGISTER that
    // does reach a node is judged by the rules below as if the outage never happened.
    if (!haveDest && isNodeFailure(code)) return unsentRetryLocked(code, now);
    unsent_ = 0;

    ++streak_;
    if (pjsuaRetries(code)) refusals_ = 0;
    if (haveDest && haveSticky_ && pj_sockaddr_cmp(&sticky_, &regDest_) == 0)
        haveSticky_ = false;  // it just failed: back to DNS order

    if (isAuthFailure(code)) {
        // The credentials were sent and refused (a plain challenge never gets here).
        // Every node checks the same credentials: never fail over on this.
        if (holds_.empty()) {
            fprintf(stderr, "[registrar] authentication failed%s%s: not trying other "
                            "registrar nodes%s\n",
                    where.empty() ? "" : " at ", where.c_str(),
                    noDigest_ ? "" : "; check username/password");
            return refusedRetryLocked(code, retryAfter);
        }
        std::string why = "authentication failed" +
                          (where.empty() ? std::string() : " at " + where) +
                          "; not trying other nodes with the same credentials";
        return waitForHoldsLocked(code, why.c_str(), now);
    }

    if (code / 100 == 6) {
        // Global: no node would say otherwise. pjsua retries these every 300 s.
        if (holds_.empty()) return {};
        return waitForHoldsLocked(code, "global failure (6xx), not failing over", now);
    }

    if (!isNodeFailure(code)) {
        // 403, 404, ...: a refusal. With nothing held off this is not a failover: ask the
        // same node again, rarely. pjsua would not, and one passing refusal (a provider's
        // database down for a minute) would take the line down until a restart. Mid-
        // failover it is the node we moved to that refuses us: hold it off like a 503
        // and keep going down the list instead of stranding the trunk on it.
        if (holds_.empty()) return refusedRetryLocked(code, retryAfter);
        if (!haveDest) return waitForHoldsLocked(code, "refused mid-failover", now);
        unsigned hold = holdLocked(regDest_, code, retryAfter, now);
        if (!isTriedLocked(regDest_)) tried_.push_back(regDest_);
        return moveOnLocked(code,
                            where + " refused (" + std::to_string(code) +
                                ") and is held off for " + std::to_string(hold) + " s",
                            retryAfter, now);
    }

    // A node failure from a node we can name (one with nothing sent returned at the
    // top, in unsentRetryLocked).
    unsigned hold = holdLocked(regDest_, code, retryAfter, now);
    if (!isTriedLocked(regDest_)) tried_.push_back(regDest_);
    std::string why = where + " held off for " + std::to_string(hold) + " s";
    if (retryAfter >= 0 && static_cast<unsigned>(retryAfter) < kHoldMinSec)
        why += " (Retry-After " + std::to_string(retryAfter) + " raised to the " +
               std::to_string(kHoldMinSec) + " s minimum)";
    return moveOnLocked(code, why, retryAfter, now);
}

RegistrarFailover::Plan RegistrarFailover::unsentRetryLocked(int code, Clock::time_point now) {
    // Not through the rounds: their back-off bounds what a failing cluster costs the
    // provider. Nothing was sent here, so there is nothing to bound, and backing off would
    // keep the line unregistered for minutes after the network or DNS came back. The only
    // traffic is a lookup to the resolver.
    ++unsent_;
    const char* what = code == PJSIP_SC_BAD_GATEWAY       ? "registrar name did not resolve"
                     : code == PJSIP_SC_REQUEST_TIMEOUT   ? "registrar lookup timed out"
                                                          : "REGISTER could not be sent";
    // The first one: pjsua's quick retry, as before (a one-off DNS hiccup costs 2-10 s).
    unsigned ms = unsent_ == 1
                      ? kQuickRetryMinMs + static_cast<unsigned>(pj_rand()) % (kQuickRetrySpanMs + 1)
                      : kUnsentRetryMinMs + static_cast<unsigned>(pj_rand()) % (kUnsentRetrySpanMs + 1);
    // Never to a node that is held off, though. Once the name resolves again the
    // REGISTER goes to the head of the list, the node PJSIP would pick at that moment;
    // if every address the name last resolved to is held off or already had its try
    // this round, the head is one of those, so wait for the first hold-off to end, as
    // the round would have. (Otherwise the round simply goes on where it stopped.)
    const char* after = "";
    if (!holds_.empty() && !nextTargetLocked(now + std::chrono::milliseconds(ms))) {
        unsigned soonest = ~0u;
        for (const auto& h : holds_) soonest = std::min(soonest, secondsUntil(h.until, now));
        if (soonest * 1000 > ms) {
            ms = soonest * 1000;
            after = ", when the first hold-off ends";
        }
    }
    // That far out, pjsua's own retry timer (armed on every 408/5xx, which is every
    // code that gets here) fires first: leave it to that one, as waitForHoldsLocked
    // does, rather than announce a time that is not when the REGISTER goes.
    if (pjsuaRetries(code) && ms >= (kPjsuaRetrySec - 10) * 1000) {
        fprintf(stderr, "[registrar] %s; next REGISTER in about %u s (pjsua's retry "
                        "interval; no REGISTER was sent)\n", what, kPjsuaRetrySec);
        return {};
    }
    fprintf(stderr, "[registrar] %s; next REGISTER in %u s%s (no REGISTER was sent)\n", what,
            (ms + 500) / 1000, after);
    return {true, ms};
}

RegistrarFailover::Plan RegistrarFailover::moveOnLocked(int code, const std::string& why,
                                                        int retryAfter, Clock::time_point now) {
    // 1 s to the second node of the round, 2 s to the third, ... at most 30 s.
    const unsigned n = static_cast<unsigned>(std::max<size_t>(tried_.size(), 1));
    unsigned gap = std::min(1u << std::min(n - 1, 5u), kFailoverGapMaxSec);
    // Say which node the next REGISTER goes to, and make it true: predict the order
    // at the moment the timer fires, nudging that moment clear of any hold-off that
    // ends within a second of it (the stated and the actual target could otherwise
    // differ by which side of the boundary the send lands on).
    for (size_t pass = 0; pass <= holds_.size(); ++pass) {
        bool nudged = false;
        for (const auto& h : holds_) {
            auto at = now + std::chrono::seconds(gap);
            auto d = h.until > at ? h.until - at : at - h.until;
            if (d < std::chrono::seconds(1)) {
                gap = secondsUntil(h.until, now) + 1;
                nudged = true;
            }
        }
        if (!nudged) break;
    }
    if (const Address* next = nextTargetLocked(now + std::chrono::seconds(gap))) {
        fprintf(stderr, "[registrar] failover: %s; next REGISTER in %u s goes to %s\n",
                why.c_str(), gap, describeLocked(next->addr).c_str());
        return {true, gap * 1000};
    }
    // A lone node with no Retry-After (a single-address registrar): pjsua's quick retry.
    if (streak_ == 1 && retryAfter < 0 && holds_.size() <= 1)
        return quickRetryLocked("no other registrar address, and no Retry-After");
    return waitForHoldsLocked(code, (why + "; every registrar node has had its try this round").c_str(),
                              now);
}

RegistrarFailover::Plan RegistrarFailover::waitForHoldsLocked(int code, const char* why,
                                                              Clock::time_point now) {
    // The round is over: the next one starts after the floor (or the first hold-off
    // end, if later), and every node may be tried again in it.
    ++rounds_;
    tried_.clear();
    unsigned floor = std::min(kRoundMinSec << std::min(rounds_ - 1, 3u), kPjsuaRetrySec);
    unsigned soonest = 0;
    bool any = false;
    for (const auto& h : holds_) {
        unsigned left = secondsUntil(h.until, now);
        soonest = any ? std::min(soonest, left) : left;
        any = true;
    }
    unsigned wait = std::max(floor, soonest);
    const char* prefix = why ? why : "";
    const char* sep = why ? "; " : "";
    // At pjsua's interval, leave it to pjsua's own timer, but only for the codes it
    // re-arms on: after a 401 or 403 nothing else would ever retry.
    if (pjsuaRetries(code) && wait >= kPjsuaRetrySec - 10) {
        fprintf(stderr, "[registrar] %s%snext REGISTER in about %u s (pjsua's retry interval)\n",
                prefix, sep, kPjsuaRetrySec);
        return {};
    }
    wait = std::min(wait, kPjsuaRetrySec);
    fprintf(stderr, "[registrar] %s%snext REGISTER in %u s%s\n", prefix, sep, wait,
            wait == soonest && any ? ", when the first hold-off ends" : "");
    return {true, wait * 1000};
}

RegistrarFailover::Plan RegistrarFailover::refusedRetryLocked(int code, int retryAfter) {
    ++refusals_;
    // Credentials that never worked are most likely wrong, and a provider may ban whoever
    // repeats them: the longest wait at once.
    unsigned wait = isAuthFailure(code) && !everRegistered_
                        ? kRefusedMaxSec
                        : std::min(kRefusedMinSec << std::min(refusals_ - 1, 4u),
                                   kRefusedMaxSec);
    if (retryAfter > 0)
        wait = std::max(wait, std::min(static_cast<unsigned>(retryAfter), kHoldMaxSec));
    wait += static_cast<unsigned>(pj_rand()) % (wait / 10 + 1);
    fprintf(stderr, "[registrar] refused (%d); next REGISTER in %u s\n", code, wait);
    return {true, wait * 1000};
}

RegistrarFailover::Plan RegistrarFailover::quickRetryLocked(const char* why) {
    unsigned ms = kQuickRetryMinMs + static_cast<unsigned>(pj_rand()) % (kQuickRetrySpanMs + 1);
    fprintf(stderr, "[registrar] next REGISTER in %u s (quick retry: %s)\n", (ms + 500) / 1000,
            why);
    return {true, ms};
}

unsigned RegistrarFailover::holdLocked(const pj_sockaddr& a, int code, int retryAfter,
                                       Clock::time_point now) {
    unsigned hold = retryAfter >= 0
                        ? std::min(std::max(static_cast<unsigned>(retryAfter), kHoldMinSec),
                                   kHoldMaxSec)
                        : kHoldDefaultSec;
    holds_.erase(std::remove_if(holds_.begin(), holds_.end(),
                                [&a](const Hold& h) { return pj_sockaddr_cmp(&h.addr, &a) == 0; }),
                 holds_.end());
    holds_.push_back({a, now + std::chrono::seconds(hold), code});
    return hold;
}

// ---------------------------------------------------------------------------
// Re-REGISTER timer
// ---------------------------------------------------------------------------

void RegistrarFailover::scheduleReregister(unsigned delayMs) {
    std::lock_guard<std::mutex> lk(timerMtx_);
    if (stopping_.load() || accId_.load() < 0) return;
    const std::uint64_t gen = ++timerGen_;
    timerPending_ = pjsua_schedule_timer2(&RegistrarFailover::onTimer,
                                          reinterpret_cast<void*>(static_cast<std::uintptr_t>(gen)),
                                          delayMs) == PJ_SUCCESS;
}

void RegistrarFailover::cancelReregister() {
    std::lock_guard<std::mutex> lk(timerMtx_);
    ++timerGen_;  // a timer already in the heap fires with a stale tag and does nothing
    timerPending_ = false;
}

void RegistrarFailover::onTimer(void* userData) {
    const auto gen = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(userData));
    RegistrarFailover* self = s_self;
    if (!self) return;
    std::lock_guard<std::mutex> running(self->callMtx_);
    {
        std::lock_guard<std::mutex> lk(self->timerMtx_);
        if (gen != self->timerGen_ || !self->timerPending_) return;  // superseded
        self->timerPending_ = false;
    }
    const int acc = self->accId_.load();
    if (self->stopping_.load() || acc < 0 || !pjsua_acc_is_valid(acc)) return;

    // Cancels pjsua's own pending retry and sends now; pjsua re-arms its retry on the
    // next failure, so its schedule stays underneath this one as the backstop.
    pj_status_t st = pjsua_acc_set_registration(acc, PJ_TRUE);
    if (st == PJ_SUCCESS) return;
    if (st == PJSIP_EBUSY) {  // its result reschedules as usual
        fprintf(stderr, "[registrar] a REGISTER is already in flight; not sending another\n");
        return;
    }
    {
        // A failure inside that call may already have come back through onRegState()
        // and scheduled the next attempt; that one stands.
        std::lock_guard<std::mutex> lk(self->timerMtx_);
        if (self->timerGen_ != gen) return;
    }
    char err[PJ_ERR_MSG_SIZE];
    pj_strerror(st, err, sizeof(err));
    fprintf(stderr, "[registrar] could not send REGISTER (%s); next try in %u s\n", err,
            kRoundMinSec);
    self->scheduleReregister(kRoundMinSec * 1000);
}

// ---------------------------------------------------------------------------
// Helpers (mtx_ held)
// ---------------------------------------------------------------------------

void RegistrarFailover::purgeExpiredHoldsLocked(Clock::time_point now) {
    holds_.erase(std::remove_if(holds_.begin(), holds_.end(),
                                [now](const Hold& h) { return h.until <= now; }),
                 holds_.end());
}

const RegistrarFailover::Hold* RegistrarFailover::holdAtLocked(const pj_sockaddr& a,
                                                               Clock::time_point at) const {
    for (const auto& h : holds_)
        if (h.until > at && pj_sockaddr_cmp(&h.addr, &a) == 0) return &h;
    return nullptr;
}

bool RegistrarFailover::isStickyLocked(const pj_sockaddr& a) const {
    return haveSticky_ && pj_sockaddr_cmp(&sticky_, &a) == 0;
}

bool RegistrarFailover::isTriedLocked(const pj_sockaddr& a) const {
    for (const auto& t : tried_)
        if (pj_sockaddr_cmp(&t, &a) == 0) return true;
    return false;
}

// 0: the node that accepted us; 1: the rest, in DNS order; 2: failed earlier this
// round (its hold-off may be over, its turn is not); 3: held off.
int RegistrarFailover::rankLocked(const pj_sockaddr& a, Clock::time_point at) const {
    if (holdAtLocked(a, at)) return 3;
    if (isTriedLocked(a)) return 2;
    return isStickyLocked(a) ? 0 : 1;
}

bool RegistrarFailover::orderBeforeLocked(const pj_sockaddr& x, const pj_sockaddr& y,
                                          Clock::time_point at) const {
    const int rx = rankLocked(x, at), ry = rankLocked(y, at);
    if (rx != ry) return rx < ry;
    if (rx == 3) return holdAtLocked(x, at)->until < holdAtLocked(y, at)->until;
    return false;  // stable: DNS order
}

const RegistrarFailover::Address* RegistrarFailover::nextTargetLocked(Clock::time_point at) const {
    // What PJSIP will send to at `at`: entry 0 of the re-ordered list (the gateway's
    // pjproject has no IPv6, so every entry is IPv4), unless everything is held off.
    const Address* best = nullptr;
    for (const auto& r : regAddrs_)
        if (!best || orderBeforeLocked(r.addr, best->addr, at)) best = &r;
    if (!best || rankLocked(best->addr, at) >= 2) return nullptr;  // none left this round
    return best;
}

std::string RegistrarFailover::describeLocked(const pj_sockaddr& a) const {
    for (const auto& r : regAddrs_) {
        if (pj_sockaddr_cmp(&r.addr, &a) != 0) continue;
        if (isIpLiteral(r.name)) break;  // an IP registrar_uri: the name adds nothing
        return r.name + " (" + addrStr(a) + ")";
    }
    return addrStr(a);
}

}  // namespace teaport
