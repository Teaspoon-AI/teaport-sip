// SPDX-License-Identifier: GPL-2.0-or-later
//
// Gateway configuration. Loaded from a simple `key = value` file (see
// teaport-sip.conf.sample). Blank lines are ignored, and so is everything from a '#'
// that starts a line or follows whitespace (one inside a value, as in a password, is
// part of it); a "[section]" header is tolerated but ignored (flat keys).
#pragma once

#include <arpa/inet.h>
#include <sys/socket.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace teaport {

// One `sip_source_allow` entry: an IPv4 or IPv6 address, or a network
// in CIDR form. Parsed here, at load, so that --check-config rejects a bad one.
struct SourceNet {
    int           family = 0;     // AF_INET or AF_INET6
    unsigned char addr[16] = {};  // network byte order; IPv4 in the first 4 bytes
    int           prefix = 0;     // bits that must match: 32 (128) for one address
    std::string   text;           // as the log shows it: "192.0.2.7", "192.0.2.0/24"
};

// Whether `addr` (`family`, network byte order) is in `n`.
inline bool sourceNetContains(const SourceNet& n, int family, const unsigned char* addr) {
    if (family != n.family) return false;
    const int full = n.prefix / 8, rest = n.prefix % 8;
    if (std::memcmp(addr, n.addr, static_cast<size_t>(full)) != 0) return false;
    if (rest == 0) return true;
    const unsigned char mask = static_cast<unsigned char>(0xff << (8 - rest));
    return (addr[full] & mask) == (n.addr[full] & mask);
}

// "a.b.c.d", "a.b.c.d/n", an IPv6 address, or one with "/n". False, with the reason in
// `why`, for anything else: a name (nothing here resolves one), a prefix out of range,
// /0 (that is sip_source_filter = off), host bits set beyond the prefix (a typo for the
// network, or for a single address), or an IPv4-mapped IPv6 address (never what a
// packet's source looks like here).
inline bool parseSourceNet(const std::string& in, SourceNet& out, std::string& why) {
    const size_t slash = in.find('/');
    const std::string host = in.substr(0, slash);
    SourceNet n;
    if (inet_pton(AF_INET, host.c_str(), n.addr) == 1) {
        n.family = AF_INET;
    } else if (inet_pton(AF_INET6, host.c_str(), n.addr) == 1) {
        n.family = AF_INET6;
        static const unsigned char kMapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (std::memcmp(n.addr, kMapped, sizeof(kMapped)) == 0) {
            why = "is an IPv4-mapped IPv6 address: write it as IPv4";
            return false;
        }
    } else {
        why = "is not an IP address or a network in CIDR form (a.b.c.d, a.b.c.d/n, or "
              "IPv6); names are not resolved here";
        return false;
    }
    const int bits = n.family == AF_INET ? 32 : 128;
    n.prefix = bits;
    if (slash != std::string::npos) {
        std::string p = in.substr(slash + 1);
        if (p.empty() || p.find_first_not_of("0123456789") != std::string::npos) {
            why = "has a prefix length that is not a number";
            return false;
        }
        p.erase(0, std::min(p.find_first_not_of('0'), p.size() - 1));  // "0032" is 32
        n.prefix = p.size() > 3 ? bits + 1 : std::atoi(p.c_str());
        if (n.prefix > bits) {
            why = "has a prefix length over " + std::to_string(bits);
            return false;
        }
        if (n.prefix == 0) {
            why = "allows every address: to accept SIP from anywhere, set "
                  "sip_source_filter = off instead";
            return false;
        }
    }
    // No bits set beyond the prefix.
    for (int i = n.prefix; i < bits; ++i) {
        if (n.addr[i / 8] & (0x80 >> (i % 8))) {
            SourceNet net = n;
            for (int j = n.prefix; j < bits; ++j)
                net.addr[j / 8] &= static_cast<unsigned char>(~(0x80 >> (j % 8)));
            char buf[INET6_ADDRSTRLEN] = "";
            inet_ntop(n.family, net.addr, buf, sizeof(buf));
            why = "has address bits set beyond its /" + std::to_string(n.prefix) +
                  " prefix (the network is " + buf + "/" + std::to_string(n.prefix) +
                  "; a single address takes no prefix)";
            return false;
        }
    }
    char buf[INET6_ADDRSTRLEN] = "";
    inet_ntop(n.family, n.addr, buf, sizeof(buf));
    n.text = buf;
    if (n.prefix != bits) n.text += "/" + std::to_string(n.prefix);
    out = n;
    return true;
}

struct Config {
    // --- SIP transport ---
    std::string bindAddr = "0.0.0.0";  // UDP bind address
    int         sipPort  = 5060;

    // --- Local identity / registration ---
    std::string idUri        = "sip:svc@127.0.0.1";  // From/AOR
    bool        doRegister   = false;
    std::string registrarUri;                        // e.g. sip:192.0.2.10:5062
    std::string realm        = "*";
    std::string username;
    std::string password;
    int         regTimeout   = 300;

    // --- DNS / registrar failover ---
    // Nameservers for PJSIP's DNS resolver, each "IPv4" or "IPv4:port" (this
    // pjproject build has no IPv6, so IPv6 entries are skipped with a warning).
    // Empty = the system's, from /etc/resolv.conf (on systemd-resolved boxes that is
    // the 127.0.0.53 stub, which works). "none" = no DNS resolver: registrar names
    // resolve with getaddrinfo(), A/AAAA only, and
    // can never fail over across the provider's SRV targets.
    std::vector<std::string> nameservers;
    // Move REGISTER to the next resolved registrar address when one answers
    // 408/480/5xx, honouring Retry-After (see registrar_failover.h). Plain PJSIP behaviour
    // needs this false AND nameserver = none.
    bool        regFailover  = true;

    // --- Source allowlist ---
    // Which addresses may send the gateway SIP requests: the registrar's (every address
    // registrar_uri resolves to, all its SRV targets, learned as it resolves) plus
    // sip_source_allow. Responses are never filtered. See source_allowlist.h.
    //   enforce  a request from any other address is dropped: no answer, no state
    //   log      every request is accepted as before, and each (address, method) not on
    //            the allowlist is logged: the rollout mode, to learn which addresses
    //            the trunk really sends from before enforcing
    //   off      no filter and no log
    // Default log: enforce drops an INVITE without an answer, so with a trunk that delivers
    // calls from an address outside its registrar's SRV set it would lose every call,
    // silently. Read the log lines first (docs/DEPLOY.md). Validated at load: a value that
    // is not one of the three is an error.
    std::string            sourceFilter = "log";
    std::vector<SourceNet> sourceAllow;  // sip_source_allow: repeatable, comma-separated

    // --- Where a call's audio may come from ---
    //   sdp  only the IP address the call's SDP names, any port; RTP and RTCP from any other
    //        is dropped (rtp_source.h)
    //   any  any address, and our audio follows it: pjmedia's NAT traversal, for far ends
    //        whose SDP names an address they do not send from (a private one behind a NAT).
    //        Whoever can send to the media port can then take over a call's audio.
    // Validated at load: a value that is not one of the two is an error.
    std::string rtpSource = "sdp";

    // --- IPC to the brain ---
    std::string udsPath = "/tmp/teaport-sip.sock";

    // --- Behaviour ---
    bool        autoAnswer  = true;  // answer inbound calls with 200 immediately
    // --- Call limits, in seconds; 0 = no limit ---
    // There is one line, so a call that nobody ends turns every later caller away.
    int         ringTimeout  = 180;   // not answered by then: refused 480
    int         mediaTimeout = 60;    // answered, and no RTP or RTCP for this long: hung up
                                      // (not while on hold; see TeaportCall::checkLimits)
    int         maxCallTime  = 7200;  // from the answer: hung up
    // PJSUA2 log levels, 0..6. From 4 up, the log gets every SIP message whole.
    int         logLevel    = 3;
    int         appLogLevel = 3;

    // --- Echo cancellation (AEC) ---
    // Run pjmedia's echo canceller on the caller signal: reference = the bot
    // audio we play out to the caller, captured = the caller audio we receive.
    // Hands the brain echo-free caller audio so it stops hearing itself.
    bool        aec         = true;  // enable the echo canceller
    int         aecTailMs   = 256;   // EC tail length (ms)

    // How hard the canceller suppresses. This is a BARGE-IN knob, not just an echo
    // one: pjmedia maps it onto the WebRTC AEC's non-linear processor (nlpMode), and
    // the aggressive end removes the caller's own voice along with the echo whenever
    // both ends talk at once (double-talk). echo_webrtc.c, set_config():
    //
    //   conservative -> kAecNlpConservative
    //   moderate     -> kAecNlpModerate      (same as pjmedia's DEFAULT)
    //   aggressive   -> kAecNlpAggressive
    //   default      -> kAecNlpModerate
    //
    // (pjmedia also has an echoMode 0/3/4 mapping, but only for the mobile AECM,
    // PJMEDIA_WEBRTC_AEC_USE_MOBILE=1. Our build leaves that at its default of 0 and
    // gets the full AEC, so echoMode is not involved.)
    //
    // Default MODERATE: pjmedia's own (its DEFAULT takes the same branch). CONSERVATIVE is
    // worth trying where callers cannot interrupt the bot: an uninterruptible bot is a
    // worse failure than audible echo. Compare the two on the same frames with capture_dir.
    //
    // Validated once at load (loadConfig): an unknown value warns and keeps the
    // default, so the canceller only ever sees one of the four names.
    std::string aecAggressiveness = "moderate";

    // --- Diagnostic capture (off unless set) ---
    // A directory. When non-empty, every call writes the caller signal BOTH
    // before and after the echo canceller, sample-aligned, plus bot-playout
    // marks, so the AEC's effect is a measured A/B on the SAME frames rather
    // than an offline proxy. Files: <dir>/<callid>_pre.s16, _post.s16 (raw
    // s16le 16 kHz mono) and <callid>.marks. Empty = no capture (the default);
    // a debug tap must never be the reason a box fills its disk, so leave it
    // unset in production and point it somewhere with room for a test call.
    std::string captureDir;

    // --- filled by loadConfig, checked by validateConfig ---
    int                      keysRead = 0;  // recognised settings found in the file
    bool                     udsPathSet = false;  // uds_path given in the file
    std::vector<std::string> errors;        // settings the gateway must not run on
};

namespace detail {

inline std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

inline std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// true/yes/on/1 and false/no/off/0, in any case. Anything else is false, as it
// always was, but no longer silently: `aec = True` used to switch the canceller
// OFF without a word. Pass the key to have it named in the warning.
inline bool asBool(const std::string& v, const char* key = nullptr) {
    const std::string l = lower(v);
    if (l == "1" || l == "true" || l == "yes" || l == "on") return true;
    if (!(l == "0" || l == "false" || l == "no" || l == "off"))
        fprintf(stderr, "[config] %s%s\"%s\" is not a boolean (true/false, yes/no, "
                        "on/off, 1/0); treating it as false\n",
                key ? key : "value", key ? " = " : " ", v.c_str());
    return false;
}

// Strict form of asBool: false when `v` is not a boolean at all. For the settings
// where guessing is dangerous (`register = y` would quietly mean "never register").
inline bool parseBool(const std::string& v, bool& out) {
    const std::string l = lower(v);
    if (l == "1" || l == "true" || l == "yes" || l == "on")   { out = true;  return true; }
    if (l == "0" || l == "false" || l == "no" || l == "off")  { out = false; return true; }
    return false;
}

// `v` as a whole decimal number in lo..hi. False for anything else ("5m", "", "1e3").
inline bool parseInt(const std::string& v, int lo, int hi, int& out) {
    char* end = nullptr;
    errno = 0;
    const long n = std::strtol(v.c_str(), &end, 10);
    if (v.empty() || errno || *end != '\0' || n < lo || n > hi) return false;
    out = static_cast<int>(n);
    return true;
}

// `line` without its comment: from a '#' at the start or after whitespace to the end.
inline std::string stripComment(const std::string& line) {
    for (size_t h = line.find('#'); h != std::string::npos; h = line.find('#', h + 1))
        if (h == 0 || line[h - 1] == ' ' || line[h - 1] == '\t') return line.substr(0, h);
    return line;
}

// A key is echoed in a warning only if it looks like one. Anything else might be a
// pasted secret (a password line missing its '=' used to print it to the journal).
inline bool printableKey(const std::string& k) {
    if (k.empty() || k.size() > 40) return false;
    for (char c : k)
        if (!((c >= 'a' && c <= 'z') || c == '_')) return false;
    return true;
}

inline bool validAecAggressiveness(const std::string& v) {
    return v == "conservative" || v == "moderate" || v == "aggressive" || v == "default";
}

// Why the gateway cannot use `uri` as `key`, or "" if it can: SIP over UDP is all it speaks.
inline std::string sipUriProblem(const std::string& key, const std::string& uri) {
    std::string u;  // the URI of a "Name" <sip:...> form, without spaces
    for (char c : lower(uri))
        if (c != ' ' && c != '\t') u += c;
    if (const size_t lt = u.rfind('<'); lt != std::string::npos)
        u = u.substr(lt + 1, u.find('>', lt) - lt - 1);
    // Shown without what comes before an '@': someone may have put the password there.
    const size_t at = uri.rfind('@');
    const std::string got = " (got \"" + (at == std::string::npos ? uri : "..." + uri.substr(at)) + "\")";
    if (u.compare(0, 5, "sips:") == 0)
        return key + " is a sips: address, but the gateway speaks SIP over UDP only, not TLS";
    if (key == "id_uri" && u.compare(0, 4, "tel:") == 0 && u.size() > 4) return "";
    if (u.compare(0, 4, "sip:") != 0 || u.size() == 4)
        return key + " must be a SIP address, sip:..." + got;
    const size_t t = u.find(";transport=");
    if (t != std::string::npos && u.substr(t + 11, u.find_first_of(";?", t + 11) - t - 11) != "udp")
        return key + " asks for another transport than UDP, the only one the gateway has" + got;
    return "";
}

// The host of a sip: address, lower case; "" if it is not one.
inline std::string sipUriHost(const std::string& uri) {
    std::string u = lower(uri);
    const size_t scheme = u.find("sip:");
    if (scheme == std::string::npos) return "";
    u = u.substr(scheme + 4);
    u = u.substr(0, u.find_first_of(">;?"));
    if (const size_t at = u.rfind('@'); at != std::string::npos) u = u.substr(at + 1);
    return u.substr(0, u.find(':'));
}

// Append the comma/whitespace-separated items of `v` to `out`.
inline void appendList(const std::string& v, std::vector<std::string>& out) {
    std::string cur;
    for (char c : v + ",") {
        if (c == ',' || c == ' ' || c == '\t') {
            if (!cur.empty()) out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
}

}  // namespace detail

// Load config from `path`, overlaying onto defaults. Returns false if the file
// cannot be opened (errno says why). A line that is not `key = value`, or a key this
// build does not know, is a warning and is skipped, never an error: rolling back to
// an older binary relies on it ignoring keys a newer one added.
inline bool loadConfig(const std::string& path, Config& cfg) {
    std::ifstream in(path);
    if (!in) return false;

    std::string line;
    int lineNo = 0;
    std::set<std::string> seen;
    auto intKey = [&cfg](const std::string& key, const std::string& val, int lo, int hi, int& out) {
        if (!detail::parseInt(val, lo, hi, out))
            cfg.errors.push_back(key + " must be a number in " + std::to_string(lo) + ".." +
                                 std::to_string(hi) + " (got \"" + val + "\")");
    };
    while (std::getline(in, line)) {
        ++lineNo;
        if (lineNo == 1 && line.compare(0, 3, "\xEF\xBB\xBF") == 0) line.erase(0, 3);  // UTF-8 BOM
        if (line.find('\0') != std::string::npos) {  // a binary, not a text config: stop here
            cfg.errors.push_back("line " + std::to_string(lineNo) +
                                 " has NUL bytes: not a text config file");
            break;
        }
        const std::string whole = line;
        bool again = false;
        line = detail::trim(detail::stripComment(line));
        if (line.empty()) continue;
        if (line.front() == '[') continue;  // ignore [section] headers

        size_t eq = line.find('=');
        if (eq == std::string::npos) {
            // The line itself is not printed: it may be a secret with a typo in it.
            fprintf(stderr, "[config] %s:%d: not \"key = value\", skipped (line not shown)\n",
                    path.c_str(), lineNo);
            continue;
        }
        std::string key = detail::trim(line.substr(0, eq));
        std::string val = detail::trim(line.substr(eq + 1));

        // Neither value is printed: it may be the password.
        if (val.size() > 1 && (val.front() == '"' || val.front() == '\'') &&
            val.back() == val.front())
            fprintf(stderr, "[config] %s:%d: the quotes are taken as part of the value; leave "
                            "them out\n", path.c_str(), lineNo);
        if (key == "password") {
            const size_t text = whole.find_first_not_of('#', detail::stripComment(whole).size());
            if (text != std::string::npos && !std::strchr(" \t\r", whole[text]))
                fprintf(stderr, "[config] %s:%d: the password ends before the ' #': what follows "
                                "is taken as a comment\n", path.c_str(), lineNo);
        }
        if (key != "nameserver" && key != "nameservers" && key != "sip_source_allow" &&
            !seen.insert(key).second)
            again = true;

        ++cfg.keysRead;  // undone below for an unknown key
        if (key == "bind_addr")           cfg.bindAddr     = val;
        else if (key == "sip_port") {
            char* end = nullptr;
            errno = 0;
            const long p = std::strtol(val.c_str(), &end, 10);
            if (val.empty() || errno || end == val.c_str() || *detail::trim(end).c_str())
                cfg.errors.push_back("sip_port is not a number (\"" + val + "\")");
            else if (p < 1 || p > 65535)
                cfg.errors.push_back("sip_port must be 1..65535 (got " + val + ")");
            else
                cfg.sipPort = static_cast<int>(p);
        }
        else if (key == "id_uri")         cfg.idUri        = val;
        else if (key == "register") {
            if (!detail::parseBool(val, cfg.doRegister))
                cfg.errors.push_back("register = \"" + val + "\" is not a boolean "
                                     "(true/false, yes/no, on/off, 1/0)");
        }
        else if (key == "registrar_uri")  cfg.registrarUri = val;
        else if (key == "realm")          cfg.realm        = val;
        else if (key == "username")       cfg.username     = val;
        else if (key == "password")       cfg.password     = val;
        else if (key == "reg_timeout")    intKey(key, val, 1, 86400, cfg.regTimeout);
        else if (key == "nameserver" || key == "nameservers")
            detail::appendList(val, cfg.nameservers);  // repeatable
        else if (key == "reg_failover")   cfg.regFailover  = detail::asBool(val);
        else if (key == "sip_source_filter") {
            const std::string v = detail::lower(val);
            if (v == "enforce" || v == "log" || v == "off")
                cfg.sourceFilter = v;
            else
                cfg.errors.push_back("sip_source_filter = \"" + val + "\" is not one of "
                                     "enforce, log, off");
        }
        else if (key == "sip_source_allow") {  // repeatable
            std::vector<std::string> items;
            detail::appendList(val, items);
            for (const auto& item : items) {
                SourceNet n;
                std::string why;
                if (parseSourceNet(item, n, why))
                    cfg.sourceAllow.push_back(n);
                else
                    cfg.errors.push_back("sip_source_allow entry \"" + item + "\" " + why);
            }
        }
        else if (key == "rtp_source") {
            const std::string v = detail::lower(val);
            if (v == "sdp" || v == "any")
                cfg.rtpSource = v;
            else
                cfg.errors.push_back("rtp_source = \"" + val + "\" is not one of sdp, any");
        }
        else if (key == "uds_path")       { cfg.udsPath = val; cfg.udsPathSet = true; }
        else if (key == "auto_answer") {
            if (!detail::parseBool(val, cfg.autoAnswer))
                cfg.errors.push_back("auto_answer = \"" + val + "\" is not a boolean "
                                     "(true/false, yes/no, on/off, 1/0)");
        }
        else if (key == "ring_timeout")   intKey(key, val, 0, 86400, cfg.ringTimeout);
        else if (key == "media_timeout")  intKey(key, val, 0, 86400, cfg.mediaTimeout);
        else if (key == "max_call_time")  intKey(key, val, 0, 86400, cfg.maxCallTime);
        else if (key == "log_level")      intKey(key, val, 0, 6, cfg.logLevel);
        else if (key == "app_log_level")  intKey(key, val, 0, 6, cfg.appLogLevel);
        else if (key == "aec")            cfg.aec          = detail::asBool(val, "aec");
        else if (key == "aec_tail_ms")    intKey(key, val, 1, 1000, cfg.aecTailMs);
        else if (key == "aec_aggressiveness") {
            const std::string v = detail::lower(val);
            if (detail::validAecAggressiveness(v)) {
                cfg.aecAggressiveness = v;
            } else {
                fprintf(stderr, "[config] unknown aec_aggressiveness = \"%s\"; keeping "
                                "\"%s\" (valid: conservative, moderate, aggressive, "
                                "default)\n", val.c_str(), cfg.aecAggressiveness.c_str());
            }
        }
        else if (key == "capture_dir")    cfg.captureDir   = val;
        else {
            --cfg.keysRead;
            again = false;
            if (detail::printableKey(key))
                fprintf(stderr, "[config] %s:%d: unknown key \"%s\", ignored\n",
                        path.c_str(), lineNo, key.c_str());
            else
                fprintf(stderr, "[config] %s:%d: unknown key (not shown), ignored\n",
                        path.c_str(), lineNo);
        }
        if (again)
            fprintf(stderr, "[config] %s:%d: %s is set again; the last one counts\n",
                    path.c_str(), lineNo, key.c_str());
    }
    if (in.bad()) return false;  // a read error mid-file: never run on half a config
    if (cfg.doRegister && !cfg.username.empty() && cfg.password.empty())
        fprintf(stderr, "[config] %s: register = true with an empty password (a value that "
                        "starts with '#' is a comment)\n", path.c_str());
    if (cfg.regTimeout < 60) {
        fprintf(stderr, "[config] %s: reg_timeout = %d would keep the registrar busy; using 60\n",
                path.c_str(), cfg.regTimeout);
        cfg.regTimeout = 60;
    }
    if (cfg.doRegister && cfg.bindAddr.compare(0, 4, "127.") == 0 &&
        detail::sipUriHost(cfg.registrarUri).compare(0, 4, "127.") != 0)
        fprintf(stderr, "[config] %s: bind_addr = %s reaches this machine only: use 0.0.0.0 "
                        "unless the registrar runs here\n", path.c_str(), cfg.bindAddr.c_str());
    if (cfg.doRegister && cfg.idUri.find("@127.0.0.1") != std::string::npos &&
        cfg.registrarUri.find("127.0.0.1") == std::string::npos)
        fprintf(stderr, "[config] %s: id_uri is still %s: set it to your address at the "
                        "provider\n", path.c_str(), cfg.idUri.c_str());
    if (!cfg.doRegister && !cfg.registrarUri.empty())
        fprintf(stderr, "[config] %s: registrar_uri is set but register = false: the gateway "
                        "will not register\n", path.c_str());
    return true;
}

// The settings the gateway cannot run on, whatever else the file says. False (with
// the reason in `why`) means exit instead of starting: a gateway that "starts" on
// port 0, or registers nowhere while its unit reports active, is worse than one
// that fails where systemd and the journal show it.
inline bool validateConfig(const Config& c, std::string& why) {
    if (!c.errors.empty()) {
        why = c.errors.front();
        return false;
    }
    // An empty file, one of comments only, or something that is not this format at
    // all would otherwise run on the built-in defaults.
    if (c.keysRead == 0) {
        why = "no recognised settings in it (empty, or not a teaport-sip config)";
        return false;
    }
    if (c.sipPort < 1 || c.sipPort > 65535) {
        why = "sip_port must be 1..65535 (got " + std::to_string(c.sipPort) + ")";
        return false;
    }
    if (c.doRegister && c.registrarUri.empty()) {
        why = "register = true needs registrar_uri";
        return false;
    }
    why = detail::sipUriProblem("id_uri", c.idUri);
    if (why.empty() && c.doRegister) why = detail::sipUriProblem("registrar_uri", c.registrarUri);
    if (!why.empty()) return false;
    // Enforcing with nothing to allow drops every request the gateway is sent: with no
    // registrar to learn addresses from, the allowlist is whatever the conf lists.
    if (c.sourceFilter == "enforce" && !c.doRegister && c.sourceAllow.empty()) {
        why = "sip_source_filter = enforce with register = false and no sip_source_allow "
              "would drop every SIP request: list the addresses that may call in";
        return false;
    }
    // Every real config names the brain socket. Requiring it means a file truncated to its
    // first line or two (a full disk mid-write) is refused instead of running on the
    // /tmp default.
    if (!c.udsPathSet) {
        why = "no uds_path: name the brain socket explicitly (the built-in default is "
              "for --defaults only)";
        return false;
    }
    if (c.udsPath.empty()) {
        why = "uds_path is empty";
        return false;
    }
    if (c.udsPath.size() > 107) {  // sockaddr_un::sun_path is 108 bytes, NUL included
        why = "uds_path is longer than 107 bytes";
        return false;
    }
    return true;
}

}  // namespace teaport
