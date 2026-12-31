// SPDX-License-Identifier: GPL-2.0-or-later
//
// JSON helpers for the protocol's control messages: flat objects, built by hand and
// read back as a map of their fields, which keeps the gateway free of a JSON
// dependency. Covered by test/unit_json.cpp.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <utility>

namespace teaport {
namespace json {

namespace detail {

// Length of the well-formed UTF-8 sequence at s[i] (RFC 3629: no overlong forms, no
// surrogates, nothing over U+10FFFF), or 0 if there is none.
inline std::size_t utf8Length(const std::string& s, std::size_t i) {
    auto at = [&s](std::size_t k) -> unsigned {
        return k < s.size() ? static_cast<unsigned char>(s[k]) : 0u;
    };
    auto cont = [&at](std::size_t k) { return (at(k) & 0xC0) == 0x80; };
    const unsigned b0 = at(i), b1 = at(i + 1);
    if (b0 < 0x80) return 1;
    if (b0 >= 0xC2 && b0 <= 0xDF) return cont(i + 1) ? 2 : 0;
    if (b0 >= 0xE0 && b0 <= 0xEF) {
        if (!cont(i + 1) || !cont(i + 2)) return 0;
        if (b0 == 0xE0 && b1 < 0xA0) return 0;  // overlong
        if (b0 == 0xED && b1 > 0x9F) return 0;  // surrogate
        return 3;
    }
    if (b0 >= 0xF0 && b0 <= 0xF4) {
        if (!cont(i + 1) || !cont(i + 2) || !cont(i + 3)) return 0;
        if (b0 == 0xF0 && b1 < 0x90) return 0;  // overlong
        if (b0 == 0xF4 && b1 > 0x8F) return 0;  // over U+10FFFF
        return 4;
    }
    return 0;
}

inline void appendUtf8(std::string& out, std::uint32_t cp) {
    auto put = [&out](std::uint32_t b) { out += static_cast<char>(b); };
    if (cp < 0x80) {
        put(cp);
    } else if (cp < 0x800) {
        put(0xC0 | (cp >> 6));
        put(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        put(0xE0 | (cp >> 12));
        put(0x80 | ((cp >> 6) & 0x3F));
        put(0x80 | (cp & 0x3F));
    } else {
        put(0xF0 | (cp >> 18));
        put(0x80 | ((cp >> 12) & 0x3F));
        put(0x80 | ((cp >> 6) & 0x3F));
        put(0x80 | (cp & 0x3F));
    }
}

inline void skipSpace(const std::string& s, std::size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
}

// The four hex digits at s[i]. Advances past them.
inline bool readHex4(const std::string& s, std::size_t& i, std::uint32_t& out) {
    if (s.size() - i < 4) return false;
    out = 0;
    for (int k = 0; k < 4; ++k) {
        const char c = s[i++];
        std::uint32_t d;
        if (c >= '0' && c <= '9')      d = static_cast<std::uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<std::uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<std::uint32_t>(c - 'A' + 10);
        else return false;
        out = out << 4 | d;
    }
    return true;
}

// The string whose opening quote is s[i], decoded. Advances past the closing quote.
inline bool readString(const std::string& s, std::size_t& i, std::string& out) {
    out.clear();
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        const char c = s[i++];
        if (c == '"') return true;
        if (static_cast<unsigned char>(c) < 0x20) return false;  // must be escaped
        if (c != '\\') {
            const std::size_t n = utf8Length(s, i - 1);
            if (!n) return false;
            out.append(s, i - 1, n);
            i += n - 1;
            continue;
        }
        if (i >= s.size()) return false;
        switch (s[i++]) {
            case '"':  out += '"';  break;
            case '\\': out += '\\'; break;
            case '/':  out += '/';  break;
            case 'b':  out += '\b'; break;
            case 'f':  out += '\f'; break;
            case 'n':  out += '\n'; break;
            case 'r':  out += '\r'; break;
            case 't':  out += '\t'; break;
            case 'u': {
                std::uint32_t cp;
                if (!readHex4(s, i, cp)) return false;
                if (cp >= 0xD800 && cp <= 0xDBFF) {  // the first half of a pair
                    std::uint32_t low = 0;
                    std::size_t j = i + 2;
                    if (s.compare(i, 2, "\\u") == 0 && readHex4(s, j, low) &&
                        low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        i = j;
                    } else {
                        cp = 0xFFFD;
                    }
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    cp = 0xFFFD;
                }
                appendUtf8(out, cp);
                break;
            }
            default: return false;
        }
    }
    return false;  // no closing quote
}

inline bool skipNumber(const std::string& s, std::size_t& i) {
    auto digits = [&s, &i] {
        const std::size_t start = i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
        return i > start;
    };
    if (i < s.size() && s[i] == '-') ++i;
    if (i < s.size() && s[i] == '0') ++i;
    else if (!digits()) return false;
    if (i < s.size() && s[i] == '.') {
        ++i;
        if (!digits()) return false;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
        ++i;
        if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
        if (!digits()) return false;
    }
    return true;
}

// Skips one value of any kind. Containers in it may nest `depth` deep.
inline bool skipValue(const std::string& s, std::size_t& i, int depth = 32) {
    if (i >= s.size()) return false;
    std::string ignored;
    if (s[i] == '"') return readString(s, i, ignored);
    for (const char* word : {"true", "false", "null"}) {
        const std::size_t n = std::strlen(word);
        if (s.compare(i, n, word) == 0) {
            i += n;
            return true;
        }
    }
    if (s[i] != '{' && s[i] != '[') return skipNumber(s, i);
    const bool object = s[i++] == '{';
    const char close = object ? '}' : ']';
    if (depth == 0) return false;
    skipSpace(s, i);
    if (i < s.size() && s[i] == close) {
        ++i;
        return true;
    }
    for (;;) {
        skipSpace(s, i);
        if (object) {
            if (!readString(s, i, ignored)) return false;
            skipSpace(s, i);
            if (i >= s.size() || s[i++] != ':') return false;
            skipSpace(s, i);
        }
        if (!skipValue(s, i, depth - 1)) return false;
        skipSpace(s, i);
        if (i >= s.size()) return false;
        const char c = s[i++];
        if (c == close) return true;
        if (c != ',') return false;
    }
}

}  // namespace detail

// `s` with every byte that is not part of well-formed UTF-8 replaced by U+FFFD. SIP
// headers are the caller's to write, and a Latin-1 display name is not UTF-8; JSON
// must be, or a strict decoder in the brain rejects the whole message.
inline std::string toUtf8(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        if (const std::size_t n = detail::utf8Length(s, i)) {
            out.append(s, i, n);
            i += n;
        } else {
            out += "\xEF\xBF\xBD";
            ++i;
        }
    }
    return out;
}

// Escape a value for embedding inside a JSON double-quoted string: at most `max` bytes of
// result, cut between characters.
inline std::string escape(const std::string& s, std::size_t max = std::string::npos) {
    static const char* const hex = "0123456789abcdef";
    const std::string in = toUtf8(s);
    std::string out;
    out.reserve(in.size() + 8);
    for (std::size_t i = 0; i < in.size();) {
        const std::size_t n = detail::utf8Length(in, i);
        const char c = in[i];
        std::string one;
        switch (c) {
            case '"':  one = "\\\""; break;
            case '\\': one = "\\\\"; break;
            case '\n': one = "\\n";  break;
            case '\r': one = "\\r";  break;
            case '\t': one = "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20)
                    one = std::string("\\u00") + hex[(c >> 4) & 0xF] + hex[c & 0xF];
                else
                    one.assign(in, i, n);
        }
        if (one.size() > max - out.size()) break;
        out += one;
        i += n;
    }
    return out;
}

// A field of a flat object: a string, decoded, or the text of any other value.
struct Value {
    bool        isString = false;
    std::string text;
};
using Object = std::map<std::string, Value>;

// The fields of `doc`, which must be one whole JSON object and nothing after it. False if
// it is not, or names a field twice: acting on half a message could hang up the wrong call.
inline bool parse(const std::string& doc, Object& out) {
    out.clear();
    std::size_t i = 0;
    detail::skipSpace(doc, i);
    if (i >= doc.size() || doc[i++] != '{') return false;
    detail::skipSpace(doc, i);
    if (i < doc.size() && doc[i] == '}') {
        ++i;
    } else {
        for (;;) {
            std::string name;
            Value v;
            detail::skipSpace(doc, i);
            if (!detail::readString(doc, i, name)) return false;
            detail::skipSpace(doc, i);
            if (i >= doc.size() || doc[i++] != ':') return false;
            detail::skipSpace(doc, i);
            if (i < doc.size() && doc[i] == '"') {
                v.isString = true;
                if (!detail::readString(doc, i, v.text)) return false;
            } else {
                const std::size_t start = i;
                if (!detail::skipValue(doc, i)) return false;
                v.text = doc.substr(start, i - start);
            }
            if (!out.emplace(std::move(name), std::move(v)).second) return false;
            detail::skipSpace(doc, i);
            if (i >= doc.size()) return false;
            const char c = doc[i++];
            if (c == '}') break;
            if (c != ',') return false;
        }
    }
    detail::skipSpace(doc, i);
    return i == doc.size();
}

// The string in field `key`, or "" if there is none.
inline std::string getString(const Object& o, const std::string& key) {
    const auto it = o.find(key);
    return it != o.end() && it->second.isString ? it->second.text : std::string();
}

}  // namespace json
}  // namespace teaport
