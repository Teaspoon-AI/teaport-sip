// SPDX-License-Identifier: GPL-2.0-or-later
//
// Unit tests for src/ipc/json_util.h. No framework: prints each failure, exits 1 on any.
#include "ipc/json_util.h"

#include <cstdio>
#include <string>

namespace {
int failures = 0;

void expect(const char* what, const std::string& got, const std::string& want) {
    if (got == want) return;
    ++failures;
    std::printf("FAIL  %s: got \"%s\", want \"%s\"\n", what, got.c_str(), want.c_str());
}
}  // namespace

int main() {
    using teaport::json::escape;
    // The string field `key` of `doc`; "!" if the document is refused.
    const auto getString = [](const std::string& doc, const std::string& key) {
        teaport::json::Object o;
        return teaport::json::parse(doc, o) ? teaport::json::getString(o, key) : std::string("!");
    };
    using teaport::json::toUtf8;
    const std::string bad = "\xEF\xBF\xBD";  // U+FFFD

    // What the gateway sends
    expect("plain", escape("sip:alice@example.net"), "sip:alice@example.net");
    expect("quote and backslash", escape("\"A\\B\""), "\\\"A\\\\B\\\"");
    expect("control characters", escape(std::string("a\nb\x01", 4)), "a\\nb\\u0001");
    expect("UTF-8 kept", escape("Zo\xC3\xAB \xF0\x9F\x93\x9E"), "Zo\xC3\xAB \xF0\x9F\x93\x9E");
    expect("Latin-1 repaired", escape("Zo\xEB <sip:z@x>"), "Zo" + bad + " <sip:z@x>");
    expect("overlong", toUtf8("\xC0\xAF"), bad + bad);
    expect("surrogate", toUtf8("\xED\xA0\x80"), bad + bad + bad);
    expect("over U+10FFFF", toUtf8("\xF4\x90\x80\x80"), bad + bad + bad + bad);
    expect("cut short", toUtf8("a\xE2\x82"), "a" + bad + bad);

    // What the brain sends
    expect("field", getString("{\"type\":\"call.answer\",\"call_id\":\"x@y\"}", "call_id"), "x@y");
    expect("spaces", getString(" { \"a\" : 1 , \"b\" : \"c\" } ", "b"), "c");
    expect("missing", getString("{\"a\":\"b\"}", "c"), "");
    expect("null is not the next string", getString("{\"call_id\":null,\"x\":\"y\"}", "call_id"), "");
    expect("a value is not a key", getString("{\"a\":\"type\",\"type\":\"b\"}", "type"), "b");
    expect("nested is skipped", getString("{\"a\":{\"type\":\"no\",\"l\":[1,\"}\"]},\"type\":\"b\"}", "type"), "b");
    expect("escapes", getString("{\"a\":\"\\\"\\\\\\/\\n\\u00e9\"}", "a"), "\"\\/\n\xC3\xA9");
    expect("surrogate pair", getString("{\"a\":\"\\ud83d\\udcde\"}", "a"), "\xF0\x9F\x93\x9E");
    expect("lone surrogate", getString("{\"a\":\"\\ud83dx\"}", "a"), bad + "x");
    for (const char* doc : {"", "{", "[]", "{\"a\"", "{\"a\":", "{\"a\":\"b", "{\"a\":\"b\"", "{\"a\":\"\\",
                            "{\"a\":\"\\u00\"}", "{\"a\":\"\\q\"}", "{\"b\":1", "{\"b\":}", "{\"a\":\"b\",}",
                            "{\"a\":\"b\"} x", "{\"a\":\"b\",\"y\":[}", "{\"a\":\"b\",\"y\":][}",
                            "{\"a\":\"b\",\"y\":tru e}", "{\"a\":\"b\",\"y\":01}", "{\"a\":\"b\",\"y\":[1,]}",
                            "{\"a\":\"b\",\"y\":1.}", "{\"a\":\"b\xFF\"}", "{\"a\":\"b\n\"}", "{\"a\":\"b\",\"a\":\"c\"}", "not json"})
        expect(doc, getString(doc, "a"), "!");
    expect("other values", getString("{\"y\":[1,{\"z\":-1.5e+3},[]], \"n\" : null ,\"a\":\"b\"}", "a"), "b");
    expect("nested too deep", getString("{\"a\":\"b\",\"y\":" + std::string(40, '[') + std::string(40, ']') + "}", "a"), "!");
    expect("empty object", getString("{}", "a"), "");
    expect("a number is not a string", getString("{\"a\":12}", "a"), "");

    // Cut to a size: between characters, never inside an escape
    expect("max", escape("abc", 2), "ab");
    expect("max, escape", escape("a\x01" "b", 6), "a");
    expect("max, UTF-8", escape("a\xC3\xAB", 2), "a");
    expect("max, fits", escape("a\x01", 7), "a\\u0001");

    // Round trip, as a Call-ID makes it
    const std::string id = "id-\xE9\"\\\n@host";
    expect("round trip", getString("{\"call_id\":\"" + escape(id) + "\"}", "call_id"), toUtf8(id));

    std::printf("json: %s\n", failures ? "FAILED" : "ok");
    return failures ? 1 : 0;
}
