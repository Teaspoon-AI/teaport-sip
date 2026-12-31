// SPDX-License-Identifier: GPL-2.0-or-later
#include "source_allowlist.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

#include <pjsua-lib/pjsua.h>  // pjsua_get_pjsip_endpt, pjsua_schedule_timer2

namespace teaport {

namespace {

SourceAllowlist* g_allow = nullptr;
pjsip_module     g_module = {};

// The method as the log may show it: printable ASCII, at most 24 characters. It is
// whatever the sender put in the request line.
std::string methodText(const pjsip_method& m) {
    std::string out;
    for (pj_ssize_t i = 0; i < m.name.slen; ++i) {
        if (out.size() == 24) {
            out += "...";
            break;
        }
        const char c = m.name.ptr[i];
        out += (c >= 0x21 && c <= 0x7e) ? c : '?';
    }
    return out.empty() ? std::string("(none)") : out;
}

// The SIP methods of RFC 3261 and its extensions (3262, 3265/6665, 3311, 3428, 3515,
// 3903, 6086). Method names are case-sensitive.
bool standardMethod(const std::string& m) {
    static const char* const kMethods[] = {"INVITE", "ACK", "BYE", "CANCEL", "OPTIONS",
                                           "REGISTER", "PRACK", "SUBSCRIBE", "NOTIFY",
                                           "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE"};
    for (const char* k : kMethods)
        if (m == k) return true;
    return false;
}

std::string sourceText(const pjsip_rx_data* rdata) {
    const bool v6 = rdata->pkt_info.src_addr.addr.sa_family == pj_AF_INET6();
    return (v6 ? "[" : "") + std::string(rdata->pkt_info.src_name) + (v6 ? "]:" : ":") +
           std::to_string(rdata->pkt_info.src_port);
}

std::string pjToStd(const pj_str_t& s) {
    return std::string(s.ptr, s.slen > 0 ? static_cast<size_t>(s.slen) : 0);
}

}  // namespace

bool SourceAllowlist::Addr::operator==(const Addr& o) const {
    return family == o.family && std::memcmp(bytes, o.bytes, sizeof(bytes)) == 0;
}

bool SourceAllowlist::toAddr(const pj_sockaddr& sa, Addr& out) {
    out = Addr{};
    if (sa.addr.sa_family == pj_AF_INET()) {
        out.family = AF_INET;
        std::memcpy(out.bytes, &sa.ipv4.sin_addr, 4);
        return true;
    }
    if (sa.addr.sa_family == pj_AF_INET6()) {
        static const unsigned char kMapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        const unsigned char* b = reinterpret_cast<const unsigned char*>(&sa.ipv6.sin6_addr);
        if (std::memcmp(b, kMapped, sizeof(kMapped)) == 0) {
            // An IPv4 sender on a dual-stack socket (the gateway has none today): match it
            // as the IPv4 address it is.
            out.family = AF_INET;
            std::memcpy(out.bytes, b + 12, 4);
        } else {
            out.family = AF_INET6;
            std::memcpy(out.bytes, b, 16);
        }
        return true;
    }
    return false;
}

bool SourceAllowlist::install(const Config& cfg, unsigned learnedTtlMs) {
    static_assert(PJSIP_MOD_PRIORITY_TRANSPORT_LAYER - 2 < PJSIP_MOD_PRIORITY_TSX_LAYER,
                  "the allowlist must see a request before the transaction "
                  "layer");
    if (g_allow) {
        fprintf(stderr, "[acl] source allowlist: already installed\n");
        return false;
    }
    mode_ = cfg.sourceFilter == "enforce" ? Mode::kEnforce
          : cfg.sourceFilter == "off"     ? Mode::kOff
                                          : Mode::kLog;
    static_ = cfg.sourceAllow;
    registers_ = cfg.doRegister;
    if (learnedTtlMs) learnedTtl_ = std::chrono::milliseconds(learnedTtlMs);
    if (cfg.doRegister) {
        // The host, for the log: "sip:host[:port][;params]", user part dropped.
        std::string h = cfg.registrarUri;
        size_t at = h.find('@');
        size_t colon = h.find(':');
        h = h.substr(at != std::string::npos ? at + 1 : colon != std::string::npos ? colon + 1 : 0);
        h = h.substr(0, h.find_first_of(";>?"));
        regHost_ = h.empty() ? cfg.registrarUri : h;
    }

    // The list is kept in every mode, off included: the trunk credentials guard
    // (trunk_auth.h) asks it which addresses are the trunk's.
    active_ = true;

    // Off: the module only learns where each REGISTER goes (onTxRequest); it never sees a
    // request that comes in.
    g_module.name = pj_str(const_cast<char*>("mod-teaport-source-allowlist"));
    g_module.id = -1;
    g_module.priority = PJSIP_MOD_PRIORITY_TRANSPORT_LAYER - 2;
    g_module.on_rx_request = mode_ == Mode::kOff ? nullptr : &SourceAllowlist::onRxRequest;
    g_module.on_tx_request = &SourceAllowlist::onTxRequest;
    g_allow = this;
    const pj_status_t st = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &g_module);
    if (st != PJ_SUCCESS) {
        g_allow = nullptr;
        char err[PJ_ERR_MSG_SIZE];
        pj_strerror(st, err, sizeof(err));
        if (mode_ == Mode::kEnforce) {
            fprintf(stderr, "[acl] could not register the source allowlist module: %s\n", err);
            return false;
        }
        fprintf(stderr, "[acl] WARNING: could not register the source allowlist module (%s); "
                        "%sthe trunk's addresses are learned from DNS only, not from where "
                        "each REGISTER goes\n", err,
                mode_ == Mode::kLog ? "nothing is logged, and " : "");
        return true;
    }

    if (mode_ == Mode::kOff) {
        std::string list;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            list = describeLocked();
        }
        fprintf(stderr, "[acl] source filter OFF (sip_source_filter = off): SIP requests are "
                        "accepted from any address and not logged; the trunk's "
                        "addresses are still kept, for the trunk credentials: "
                        "%s\n", list.c_str());
        return true;
    }

    if (mode_ == Mode::kEnforce)
        fprintf(stderr, "[acl] source filter ENFORCE: a SIP request from an address not on "
                        "the allowlist is dropped, nothing sent\n");
    else
        fprintf(stderr, "[acl] source filter LOG, NOT ENFORCED: requests from addresses not "
                        "on the allowlist are accepted as before and logged; set "
                        "sip_source_filter = enforce once the log shows the trunk's "
                        "addresses (docs/DEPLOY.md)\n");
    std::string list;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        list = describeLocked();
    }
    fprintf(stderr, "[acl] allowlist: %s\n", list.c_str());
    bool v6 = false;
    for (const auto& n : static_) v6 = v6 || n.family == AF_INET6;
    if (v6)
        fprintf(stderr, "[acl] note: the SIP transport is IPv4 only, so the IPv6 entries in "
                        "sip_source_allow cannot match anything yet\n");
    if (static_.empty() && !registers_)
        fprintf(stderr, "[acl] the allowlist is empty (register = false, no "
                        "sip_source_allow): every request is logged as not on it\n");
    // Enforcing on a registrar that can only ever resolve A records: then the allowlist
    // is that one host's addresses, never the provider's other nodes. Said here, not as
    // a [config] warning, which would make deploy-gateway.sh refuse a config that is
    // legitimate (a single-node trunk).
    if (mode_ == Mode::kEnforce && registers_ && static_.empty()) {
        const char* why = nullptr;
        bool none = !cfg.nameservers.empty();
        for (const auto& n : cfg.nameservers) {
            std::string l = n;
            for (char& c : l) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            none = none && (l == "none" || l == "off");
        }
        std::string host = regHost_;  // "host[:port]" or "[v6]:port"
        bool port = false, ip = false;
        if (!host.empty() && host[0] == '[') {
            ip = true;
            port = host.find("]:") != std::string::npos;
        } else if (std::count(host.begin(), host.end(), ':') == 1) {
            port = true;
            host = host.substr(0, host.find(':'));
        }
        if (!ip) {
            pj_str_t h = pj_str(const_cast<char*>(host.c_str()));
            pj_in_addr a4;
            pj_in6_addr a6;
            ip = pj_inet_pton(pj_AF_INET(), &h, &a4) == PJ_SUCCESS ||
                 pj_inet_pton(pj_AF_INET6(), &h, &a6) == PJ_SUCCESS;
        }
        if (ip) why = "registrar_uri is an IP address";
        else if (port) why = "registrar_uri has an explicit port, so it is looked up A-only";
        else if (none) why = "nameserver = none: names resolve A-only through getaddrinfo()";
        if (why)
            fprintf(stderr, "[acl] WARNING: enforce with no sip_source_allow, and %s: the "
                            "allowlist can only ever hold that host's own addresses, never the "
                            "provider's other nodes (no SRV lookup); a call from any of them "
                            "is dropped\n", why);
    }
    return true;
}

std::string SourceAllowlist::describeLocked() const {
    std::string out;
    auto add = [&out](const std::string& s) { out += (out.empty() ? "" : ", ") + s; };
    for (const auto& l : learned_) add(l.text + " (registrar: " + l.name + ")");
    if (registers_ && learned_.empty())
        add("the addresses of registrar " + regHost_ + " (none yet: learned when it resolves)");
    for (const auto& n : static_) add(n.text + " (sip_source_allow)");
    if (out.empty()) out = "empty";
    return out;
}

// ---------------------------------------------------------------------------
// Learning the registrar's addresses
// ---------------------------------------------------------------------------

void SourceAllowlist::learnRegistrar(const std::string& host, const pjsip_server_addresses& a) {
    if (!active_) return;  // install() has not run
    std::vector<Learned> found;
    for (unsigned i = 0; i < a.count; ++i) {
        Learned l;
        if (!toAddr(a.entry[i].addr, l.addr)) continue;
        char buf[PJ_INET6_ADDRSTRLEN];
        pj_sockaddr_print(&a.entry[i].addr, buf, sizeof(buf), 0);
        l.text = buf;
        l.name = a.entry[i].name.slen > 0 ? pjToStd(a.entry[i].name) : host;
        found.push_back(std::move(l));
    }
    if (found.empty()) return;
    std::string warning;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        warning = aOnlyWarningLocked(host, found);
    }
    if (!warning.empty()) fprintf(stderr, "%s\n", warning.c_str());
    learn(found, "resolved");
}

std::string SourceAllowlist::aOnlyWarningLocked(const std::string& host,
                                                const std::vector<Learned>& found) {
    // A resolution whose every address is named after the host itself had no SRV records
    // behind it: the A-record fallback, through DNS or through getaddrinfo() when DNS
    // fails (registrar_failover.h). It is a success like any other, so it keeps the
    // addresses it returns fresh, while the SRV targets it does not return age towards
    // kLearnedTtlSec. Say so once, when it happens with SRV-learned addresses on the list,
    // and again only after an SRV answer has been seen in between.
    auto same = [](const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i)
            if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i])))
                return false;
        return true;
    };
    bool aOnly = true;
    for (const auto& f : found) aOnly = aOnly && same(f.name, host);
    if (!aOnly) {
        aOnlyWarned_ = false;
        return std::string();
    }
    if (aOnlyWarned_) return std::string();
    std::string missing;
    for (const auto& l : learned_) {
        if (same(l.name, host) || l.name.find(", REGISTER destination") != std::string::npos)
            continue;
        bool returned = false;
        for (const auto& f : found) returned = returned || f.addr == l.addr;
        if (!returned) missing += (missing.empty() ? "" : ", ") + l.text + " (" + l.name + ")";
    }
    if (missing.empty()) return std::string();
    aOnlyWarned_ = true;
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(learnedTtl_).count();
    const std::string ttl = secs >= 3600 && secs % 3600 == 0 ? std::to_string(secs / 3600) + " h"
                                                           : std::to_string(secs) + " s";
    return "[acl] WARNING: registrar " + host + " resolved to its A records only (no SRV "
           "answer: an SRV lookup is failing, or DNS is and getaddrinfo() answered); the SRV "
           "targets it did not return stay on the allowlist for " + ttl +
           " after they were last seen and are then dropped: " + missing;
}

pj_status_t SourceAllowlist::onTxRequest(pjsip_tx_data* tdata) {
    // Where each REGISTER goes: always one of the registrar's addresses. This covers a
    // gateway whose resolver hook did not install (registrar_failover.h falls back to
    // PJSIP's own resolution then, which the hook would have reported).
    SourceAllowlist* self = g_allow;
    if (self && tdata->msg && tdata->msg->type == PJSIP_REQUEST_MSG &&
        tdata->msg->line.req.method.id == PJSIP_REGISTER_METHOD) {
        Learned l;
        if (toAddr(tdata->tp_info.dst_addr, l.addr)) {
            char buf[PJ_INET6_ADDRSTRLEN];
            pj_sockaddr_print(&tdata->tp_info.dst_addr, buf, sizeof(buf), 0);
            l.text = buf;
            l.name = self->regHost_ + ", REGISTER destination";
            self->learn({l}, "REGISTER");
        }
    }
    return PJ_SUCCESS;
}

void SourceAllowlist::learn(const std::vector<Learned>& found, const char* via) {
    std::string line;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        const auto now = Clock::now();
        for (const auto& f : found) {
            auto it = std::find_if(learned_.begin(), learned_.end(),
                                   [&f](const Learned& l) { return l.addr == f.addr; });
            if (it != learned_.end()) {
                it->seen = now;
                // A REGISTER destination only confirms an address; the resolution names it.
                if (std::strcmp(via, "resolved") == 0) it->name = f.name;
                continue;
            }
            Learned l = f;
            l.seen = now;
            learned_.push_back(std::move(l));
        }
        // The list ages only here, when something was learned: a successful resolution
        // of the registrar name, or a REGISTER leaving for one of its addresses (which a
        // REGISTER does only after a successful resolution). A failing resolution never
        // gets here, so it never shrinks the list. An address unseen for the TTL goes,
        // then the least recently seen beyond the cap.
        learned_.erase(std::remove_if(learned_.begin(), learned_.end(),
                                      [&](const Learned& l) { return now - l.seen > learnedTtl_; }),
                       learned_.end());
        if (learned_.size() > kMaxLearned) {
            std::stable_sort(learned_.begin(), learned_.end(),
                             [](const Learned& x, const Learned& y) { return x.seen > y.seen; });
            learned_.resize(kMaxLearned);
        }
        std::vector<std::string> keys;
        for (const auto& l : learned_) keys.push_back(l.text);
        std::sort(keys.begin(), keys.end());
        std::string sig;
        for (const auto& k : keys) sig += k + ";";
        if (sig != learnedSig_) {
            learnedSig_ = sig;
            line = describeLocked();
        }
    }
    if (!line.empty()) fprintf(stderr, "[acl] allowlist now: %s\n", line.c_str());
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

pj_bool_t SourceAllowlist::onRxRequest(pjsip_rx_data* rdata) {
    SourceAllowlist* self = g_allow;
    return self ? self->check(rdata) : PJ_FALSE;
}

std::string SourceAllowlist::matchLocked(const Addr& a) const {
    for (const auto& l : learned_)
        if (l.addr == a) return "registrar: " + l.name;
    for (const auto& n : static_)
        if (sourceNetContains(n, a.family, a.bytes)) return "sip_source_allow " + n.text;
    return std::string();
}

bool SourceAllowlist::isTrunk(const pj_sockaddr& sa, std::string* match) {
    Addr a;
    if (!active_ || !toAddr(sa, a)) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    std::string m = matchLocked(a);
    if (match) *match = m;
    return !m.empty();
}

pj_bool_t SourceAllowlist::check(pjsip_rx_data* rdata) {
    Addr src;
    const bool known = toAddr(rdata->pkt_info.src_addr, src);
    const bool enforce = mode_ == Mode::kEnforce;
    const std::string method = methodText(rdata->msg_info.msg->line.req.method);
    pjsip_via_hdr* via = rdata->msg_info.via;  // pjsip_tpmgr_receive_packet requires one
    const bool maddr = enforce && via && via->maddr_param.slen > 0;

    bool allowed = false, arm = false;
    std::string line;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        const std::string match = known ? matchLocked(src) : std::string();
        allowed = !match.empty();
        const auto now = Clock::now();
        if (now - windowStart_ >= std::chrono::milliseconds(kWindowMs)) {
            windowStart_ = now;
            windowNew_ = windowMore_ = 0;
        }

        // A line per (address, verdict, method), budgeted (source_allowlist.h): an
        // address's first line from its own budget, its further ones from another, and at
        // most kOtherMethodsPerAddr non-standard method names for an address not on the
        // allowlist. A stripped maddr counts as a method of its own here, so it gets its
        // line even for a method already logged.
        std::string addrKey(reinterpret_cast<const char*>(src.bytes), sizeof(src.bytes));
        addrKey += static_cast<char>(src.family);
        addrKey += allowed ? '+' : '-';
        const std::string key = addrKey + (maddr && allowed ? "maddr " : "") + method;
        bool own = false;
        if (!logged_.count(key)) {
            auto it = addrLines_.find(addrKey);
            const AddrLines seen = it == addrLines_.end() ? AddrLines{} : it->second;
            // Only a standard method draws on the new-address budget: invented method names
            // (a scanner's, never a trunk's) never compete with a provider's first INVITE.
            const bool standard = standardMethod(method);
            const bool first = seen.lines == 0 && standard;
            unsigned& spent = first ? windowNew_ : windowMore_;
            const unsigned budget = first ? kNewAddrPerWindow : kMorePerWindow;
            if ((allowed || standard || seen.other < kOtherMethodsPerAddr) && spent < budget) {
                ++spent;
                if (logged_.size() >= kMaxLogged) {
                    logged_.clear();
                    addrLines_.clear();
                }
                logged_.insert(key);
                AddrLines& a = addrLines_[addrKey];
                ++a.lines;
                if (!standard) ++a.other;
                own = true;
            }
        }
        if (own && allowed) {
            line = "[acl] " + method + " from " + sourceText(rdata) + ": on the allowlist (" +
                   match + ")" +
                   (maddr ? "; its Via maddr is ignored: the responses go to the source" : "");
        } else if (own) {
            line = "[acl] " + method + " from " + sourceText(rdata) +
                   (enforce ? ": not on the allowlist; dropped, nothing sent"
                            : ": NOT on the allowlist; accepted (sip_source_filter = log)");
        }
        if (!allowed) {
            const std::string a(rdata->pkt_info.src_name);
            auto it = countedAddrs_.find(a);
            if (it == countedAddrs_.end() && countedAddrs_.size() >= kMaxSummaryAddrs) {
                countedOverflow_ = true;
            } else {
                Counted& c = countedAddrs_[a];
                c.hadLine = c.hadLine || own || addrLines_.count(addrKey);
                if (!own) ++c.count;
                if (!own && method == "INVITE") c.invite = true;
            }
            if (!own) {
                ++counted_;
                if (!summaryArmed_) summaryArmed_ = arm = true;
            }
        }
    }
    if (!line.empty()) fprintf(stderr, "%s\n", line.c_str());
    if (arm && pjsua_schedule_timer2(&SourceAllowlist::onSummaryTimer, this, kSummaryMs) !=
                   PJ_SUCCESS) {
        std::lock_guard<std::mutex> lk(mtx_);
        summaryArmed_ = false;  // pjsua is stopping: flushLog() sums it up
    }
    if (!allowed && enforce) {
        // Dropped: PJ_TRUE ends the dispatch here (sip_endpoint.c), so no module
        // after this one ever sees the request, and nothing is sent.
        return PJ_TRUE;
    }
    if (maddr && allowed) {
        // Accepted in enforce mode, but its responses must go where the packet came from,
        // not where its top Via's maddr says: a request forged from a trunk address would
        // otherwise have every answer, To-tag included, sent to the forger (source_
        // allowlist.h). With no maddr, pjsip_get_response_addr (sip_util.c)
        // answers to the received address (always the packet's source, set by
        // pjsip_tpmgr_receive_packet) at rport, or at the sent-by port. Every module after
        // this one, the transaction layer's response address included, sees the cleared
        // parameter, and so does the Via that responses copy.
        via->maddr_param.slen = 0;
    }
    // Otherwise on to the logger, the transaction layer and the rest, as if this module
    // were not there.
    return PJ_FALSE;
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

void SourceAllowlist::onSummaryTimer(void* self) {
    static_cast<SourceAllowlist*>(self)->summary("in the last minute");
}

void SourceAllowlist::summary(const char* when) {
    unsigned n;
    std::vector<std::pair<std::string, Counted>> addrs;
    bool overflow;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        n = counted_;
        addrs.assign(countedAddrs_.begin(), countedAddrs_.end());
        overflow = countedOverflow_;
        counted_ = 0;
        countedAddrs_.clear();
        countedOverflow_ = false;
        summaryArmed_ = false;
    }
    if (!n) return;
    // The busiest addresses, and those that had no line of their own (a new address whose
    // first line found its budget spent): by count, then address, so the line is stable.
    std::sort(addrs.begin(), addrs.end(), [](const auto& x, const auto& y) {
        return x.second.count != y.second.count ? x.second.count > y.second.count
                                                : x.first < y.first;
    });
    std::string top, unlogged;
    unsigned nTop = 0, nUnlogged = 0, totalUnlogged = 0;
    auto item = [](const std::pair<std::string, Counted>& a) {
        return a.first + " x" + std::to_string(a.second.count) +
               (a.second.invite ? " (INVITE)" : "");
    };
    for (const auto& a : addrs) {
        if (!a.second.count) continue;
        if (nTop < kSummaryTop) top += (nTop++ ? ", " : "") + item(a);
        if (!a.second.hadLine) ++totalUnlogged;
    }
    // Of the addresses that had no line of their own, those that sent an INVITE first: a
    // provider node whose first line a flood crowded out sends INVITEs.
    std::stable_sort(addrs.begin(), addrs.end(), [](const auto& x, const auto& y) {
        return x.second.invite && !y.second.invite;
    });
    for (const auto& a : addrs)
        if (a.second.count && !a.second.hadLine && nUnlogged < kSummaryTop)
            unlogged += (nUnlogged++ ? ", " : "") + item(a);
    size_t nAddrs = 0;
    for (const auto& a : addrs) nAddrs += a.second.count ? 1 : 0;
    std::string text = "[acl] ...and " + std::to_string(n) + " more requests from " +
                       std::to_string(nAddrs) + (overflow ? "+" : "") + " address" +
                       (nAddrs == 1 && !overflow ? "" : "es") + " not on the allowlist " +
                       (mode_ == Mode::kEnforce ? "dropped" : "accepted (log mode)") + " " +
                       when + ", not logged one by one; busiest: " + top;
    if (totalUnlogged)
        text += "; " + std::to_string(totalUnlogged) + " address" +
                (totalUnlogged == 1 ? "" : "es") + " had no line of " +
                (totalUnlogged == 1 ? "its" : "their") + " own: " + unlogged +
                (totalUnlogged > nUnlogged ? ", ..." : "");
    fprintf(stderr, "%s\n", text.c_str());
}

void SourceAllowlist::flushLog() {
    if (mode_ == Mode::kOff) return;
    summary("before the gateway stopped");
}

}  // namespace teaport
