#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# package-release.sh -- put a built gateway into dist/ the way it may be distributed:
#
#   teaport-sip-<version>-linux-<arch>.tar.gz   the binary, docs, notices and licenses
#   teaport-sip-<version>-source.tar.gz         the exact source of all of it, PJSIP included
#   SHA256SUMS
#
# Publish all of them together: the GPL requires the source to be offered with the binary.
#
#   bash scripts/package-release.sh     # after building a tag into build/
#   env: BUILD (build directory), PREFIX (the pjproject install), OUT (dist)
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD="${BUILD:-build}"
PREFIX="${PREFIX:-$HOME/opt/pjproject-2.18}"
OUT="${OUT:-dist}"
BIN="$BUILD/teaport-sip"
KEEP="$PREFIX/share/teaport-sip"

die() { echo "package-release: $*" >&2; exit 1; }

[ -x "$BIN" ] || die "no $BIN: build the gateway first"
[ -s "$KEEP/pjproject-src.tar.gz" ] || die "no $KEEP/pjproject-src.tar.gz: rebuild pjproject with scripts/build-pjproject.sh"
grep -qxF "PREFIX_USED=$PREFIX/lib/pkgconfig" <(sed -n 's/^PJPROJECT_PREFIX:INTERNAL=\(.*\)/PREFIX_USED=\1\/lib\/pkgconfig/p' "$BUILD/CMakeCache.txt") \
  || die "$BIN was not built against $PREFIX (set PREFIX)"

[ "$BIN" -nt "$KEEP/pjproject-src.tar.gz" ] || die "$BIN is older than the pjproject in $PREFIX: rebuild it"

# The source archive is HEAD, so the binary must be HEAD's too.
tag="$(git describe --exact-match --tags HEAD 2>/dev/null)" || die "HEAD is not a tag"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "the checkout has uncommitted changes"
[ "$("$BIN" --version)" = "teaport-sip $tag" ] || die "$BIN is '$("$BIN" --version)', not '$tag': rebuild it"

# Whatever the build checked, look at the result.
needed="$(readelf -d "$BIN" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
extra="$(grep -vE '^(libc|libm|libstdc\+\+|libgcc_s|libopus|libpthread|librt|libuuid|ld-linux.*)\.so' <<<"$needed" || true)"
[ -z "$extra" ] || die "the binary needs libraries THIRD_PARTY_NOTICES.md does not cover: $extra"
symbols="$(nm "$BIN" 2>/dev/null || true)"
[ -n "$symbols" ] || die "$BIN is stripped: package the unstripped build, this script strips it"
if grep -qiE 'EVP_|SSL_CTX|g7221|iLBC' <<<"$symbols"; then die "the binary contains OpenSSL, G.722.1 or iLBC"; fi
if grep -q '__assert_fail' <<<"$symbols"; then die "the binary has assertions on: rebuild pjproject with scripts/build-pjproject.sh"; fi

name="teaport-sip-${tag#v}"
arch="$(uname -m)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$OUT"

bin="$work/$name-linux-$arch"
mkdir -p "$bin"
strip -o "$bin/teaport-sip" "$BIN"
chmod 755 "$bin/teaport-sip"
if strings -a "$bin/teaport-sip" | grep -F -e "$PWD/" -e "$PREFIX/" -e "$HOME/" >&2; then
  die "the binary carries the build paths above"
fi
cp -r README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md LICENSE LICENSES THIRD_PARTY_NOTICES.md \
      teaport-sip.conf.sample docs examples "$bin/"
cp -r "$KEEP/licenses" "$bin/third-party-licenses"  # not licenses/: LICENSES/ is there
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$OUT/$name-linux-$arch.tar.gz" "$(basename "$bin")"

src="$work/$name-source"
mkdir -p "$src"
git archive HEAD | tar -x -C "$src"
tar -xzf "$KEEP/pjproject-src.tar.gz" -C "$src"
cat > "$src/BUILD-FROM-THIS-ARCHIVE.md" <<EOF
The source of $name: the gateway, and in pjproject/ the PJSIP it is built with.

    PREFIX=\$PWD/pj SRC_DIR=\$PWD/pjproject scripts/build-pjproject.sh
    PKG_CONFIG_PATH=\$PWD/pj/lib/pkgconfig cmake -S . -B build
    cmake --build build
EOF
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$OUT/$name-source.tar.gz" "$(basename "$src")"

(cd "$OUT" && sha256sum "$name-linux-$arch.tar.gz" "$name-source.tar.gz" > SHA256SUMS && cat SHA256SUMS)
echo "needs on the target: $(tr '\n' ' ' <<<"$needed")"
echo "glibc $(objdump -T "$BIN" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1 | sed 's/GLIBC_//') or newer"
