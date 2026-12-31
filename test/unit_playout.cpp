// SPDX-License-Identifier: GPL-2.0-or-later
//
// Unit tests for src/playout.h. No framework: prints each failure, exits 1 on any.
#include "playout.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {
int failures = 0;

void check(const char* what, bool ok) {
    if (ok) return;
    ++failures;
    std::printf("FAIL  %s\n", what);
}

std::string notices(teaport::Playout& p) {
    std::string out;
    for (const auto& n : p.takeNotices()) out += n.callId + "/" + n.name + (n.cleared ? "- " : "+ ");
    return out;
}
}  // namespace

int main() {
    using teaport::Playout;
    Playout p(1000, 3);
    const std::vector<std::uint8_t> pcm(1000, 7);
    std::uint8_t out[640];

    check("no call: refused", p.push(0, pcm.data(), 10) == Playout::Push::WrongStream &&
                                  p.mark(0, "m") == Playout::Mark::WrongStream && !p.clear(0));
    p.begin(1, "A");
    check("another stream: refused", p.push(2, pcm.data(), 10) == Playout::Push::WrongStream);

    // Any size in, any size out
    check("push", p.push(1, pcm.data(), 700) == Playout::Push::Ok);
    p.mark(1, "a");
    check("full: refused whole", p.push(1, pcm.data(), 301) == Playout::Push::Full);
    check("another stream pops nothing", p.pop(2, out, 640) == 0);
    check("first frame", p.pop(1, out, 640) == 640 && notices(p).empty());
    check("the rest, and the mark", p.pop(1, out, 640) == 60 && notices(p) == "A/a+ ");
    check("empty", p.pop(1, out, 640) == 0);
    p.mark(1, "b");
    check("a mark with nothing before it", notices(p) == "A/b+ ");

    // Clear
    p.push(1, pcm.data(), 640);
    p.mark(1, "c");
    p.mark(1, "d");
    p.mark(1, "e");
    check("too many marks", p.mark(1, "f") == Playout::Mark::Full);
    check("clear", p.clear(1) && p.pop(1, out, 640) == 0 && notices(p) == "A/c- A/d- A/e- ");
    p.push(1, pcm.data(), 20);
    p.mark(1, "g");
    check("after a clear", p.pop(1, out, 640) == 20 && notices(p) == "A/g+ ");

    // The next call gets nothing of this one, and a late end does not touch it
    p.push(1, pcm.data(), 640);
    p.mark(1, "h");
    p.begin(2, "B");
    check("the next call starts empty", p.pop(2, out, 640) == 0 && notices(p).empty());
    check("late audio: refused", p.push(1, pcm.data(), 10) == Playout::Push::WrongStream);
    p.push(2, pcm.data(), 30);
    p.end(1);
    check("late end: ignored", p.drop() == 30);
    p.end(2);
    check("ended: refused", p.push(2, pcm.data(), 10) == Playout::Push::WrongStream);

    std::printf("playout: %s\n", failures ? "FAILED" : "ok");
    return failures ? 1 : 0;
}
