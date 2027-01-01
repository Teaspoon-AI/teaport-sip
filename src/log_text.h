// SPDX-License-Identifier: GPL-2.0-or-later
//
// Text from the network, as the log may show it. A caller chooses its Call-ID, URIs and
// method names, and a registrar its reason texts: printed as they are, they could carry
// terminal escapes, or read like another line of the gateway's own. Every such string goes
// through here on its way to stderr. For the log only: the brain gets the original.
#pragma once

#include <cstddef>
#include <cstring>
#include <string>

#include <pj/types.h>

namespace teaport {

// Printable ASCII, at most `max` characters ("..." after a longer one). Everything else, and
// each character of `also`, becomes '?'.
inline std::string logText(const char* p, std::size_t n, std::size_t max = 96,
                           const char* also = "") {
    std::string out;
    for (std::size_t i = 0; i < n; ++i) {
        if (out.size() == max) return out + "...";
        const char c = p[i];
        out += (c >= 0x20 && c < 0x7f && !std::strchr(also, c)) ? c : '?';
    }
    return out;
}

inline std::string logText(const std::string& s, std::size_t max = 96, const char* also = "") {
    return logText(s.data(), s.size(), max, also);
}

inline std::string logText(const pj_str_t& s, std::size_t max = 96, const char* also = "") {
    return logText(s.ptr, s.slen > 0 ? static_cast<std::size_t>(s.slen) : 0, max, also);
}

// The same, as one word: without the spaces, parentheses and quotes that frame it in our
// lines. For a Call-ID above all: deploy-gateway.sh reads the calls that are up out of the
// "[call] <Call-ID> state=..." and "[call] incoming ... (id=<Call-ID>)" lines.
template <class S>
std::string logWord(const S& s, std::size_t max = 96) {
    const std::string out = logText(s, max, " ()'\"");
    return out.empty() ? std::string("(none)") : out;
}

// One entry of pjsua's own log, which may hold a whole SIP message or a caller's name. Its
// lines after the first are marked, so that none can pass for a line of the gateway's own.
inline std::string logEntry(const std::string& s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\n') out += i + 1 < s.size() ? "\n| " : "\n";
        else if (c == '\t' || (c >= 0x20 && c < 0x7f)) out += c;
        else if (c != '\r' || i + 1 == s.size() || s[i + 1] != '\n') out += '?';
    }
    return out;
}

}  // namespace teaport
