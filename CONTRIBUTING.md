# Contributing

Bug reports, provider and PBX compatibility notes, and patches are welcome.

**Reporting a bug.** Say what you ran (`teaport-sip --version`), what the far end is, and
include the log. At `log_level` 4 and up the log holds phone numbers and SIP addresses:
remove them first. For anything a stranger on the network could exploit, see
[SECURITY.md](SECURITY.md) instead.

**Sending a patch.**

1. Build as in the [README](README.md#quick-start), and run
   `ctest --test-dir build --output-on-failure`. CI runs the
   [whole suite](docs/TESTING.md), also under AddressSanitizer.
2. A fix comes with a test that fails without it.
3. The build must stay free of warnings, and `ruff check test examples` and
   `shellcheck -x -S warning` clean.
4. Keep the socket protocol backwards compatible, and [PROTOCOL.md](docs/PROTOCOL.md) with it.

**Before you simplify something odd.** pjsua calls back on several threads, and reuses call
slots and I/O handles. Many orderings and locks here guard a race that a test reproduces, and
the comment beside them says which. The header of each `src/*.h` explains its module.

Contributions are accepted under the license of the file they change: GPL-2.0-or-later, or MIT
where the header says so.

## Making a release

1. Update `CHANGELOG.md` and the version in `CMakeLists.txt`, commit, and tag it `v0.7.0`.
2. Build that tag in a clean checkout, on the oldest system you support: the binary needs its
   glibc or a newer one.
3. `bash scripts/package-release.sh` writes `dist/`: the binary with its notices and licenses,
   the complete source including PJSIP's, and checksums. It refuses a binary that does not
   match the tag, or that contains something [we cannot ship](THIRD_PARTY_NOTICES.md).
4. Publish **all** the files together. The GPL requires the source to be offered along with
   the binary.
