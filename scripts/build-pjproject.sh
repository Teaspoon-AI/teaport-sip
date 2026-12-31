#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# build-pjproject.sh — build PJSIP/PJSUA2 (C++) for the teaport-sip gateway.
#
# A native build with no Python bindings, configured lean for a telephony gateway. Used on
# Ubuntu 22.04 and 24.04, x86_64 and aarch64.
#
# Left out on purpose, so that the gateway can ship as a binary (THIRD_PARTY_NOTICES.md):
# OpenSSL, G.722.1 and iLBC. The gateway's CMakeLists.txt refuses a pjproject that has any
# of them. pjproject without OpenSSL authenticates with MD5 only, so SHA-256 is patched in
# (patches/pjproject-sha256-digest.patch).
#
# Installed beside the libraries, for scripts/package-release.sh: the exact source built
# here (share/teaport-sip/pjproject-src.tar.gz) and its licenses (share/teaport-sip/licenses).
#
# Env overrides: PJ_VERSION, PJ_COMMIT, PREFIX, SRC_DIR, JOBS, SKIP_DEPS, EXTRA_CFLAGS, EXTRA_LDFLAGS
#   PJ_COMMIT is what gets built (a commit or a tag); PJ_VERSION names it. PJ_VERSION alone
#     builds that release's tag.
#   JOBS defaults to 2: the WebRTC canceller is a heavy compile for a small board. Raise
#     it on a bigger machine (JOBS=$(nproc)).
#   SKIP_DEPS=1 leaves the system packages alone (no sudo, no apt).
#   EXTRA_* are for instrumented test builds, e.g. CI's AddressSanitizer variant:
#     EXTRA_CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address" \
#     EXTRA_LDFLAGS=-fsanitize=address PREFIX=~/opt/pjproject-2.18-asan \
#     SRC_DIR=~/src/pjproject-asan bash scripts/build-pjproject.sh
#   Leave them unset for anything that ships.
set -euo pipefail

PJ_COMMIT="${PJ_COMMIT:-${PJ_VERSION:-}}"
PJ_VERSION="${PJ_VERSION:-2.18}"
# From pjproject's 2.18.x branch, 2026-12-18: 2.18 and the security fixes since.
PJ_COMMIT="${PJ_COMMIT:-24abb0677caced2713848078e24611a7ce6d1692}"
PATCH="$(cd "$(dirname "$0")/.." && pwd)/patches/pjproject-sha256-digest.patch"
PREFIX="${PREFIX:-$HOME/opt/pjproject-${PJ_VERSION}}"
SRC_DIR="${SRC_DIR:-$HOME/src/pjproject}"
JOBS="${JOBS:-2}"

log(){ printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# libsrtp is not here: pjproject's bundled copy is used.
DEPS=(build-essential cmake autoconf libtool pkg-config git libopus-dev uuid-dev)
if [ "${SKIP_DEPS:-0}" = 1 ]; then
  log "System packages: skipped (SKIP_DEPS=1)"
elif ! command -v apt-get >/dev/null 2>&1; then
  echo "no apt-get here: install the equivalents of these, then rerun with SKIP_DEPS=1:" >&2
  echo "  ${DEPS[*]}" >&2
  exit 1
elif dpkg-query -W -f='${Status}\n' "${DEPS[@]}" 2>/dev/null | grep -c '^install ok installed$' \
     | grep -qx "${#DEPS[@]}"; then
  log "System packages: all installed"
else
  log "System packages (sudo apt-get)"
  sudo apt-get update -y
  sudo apt-get install -y "${DEPS[@]}"
fi

# Ours from an earlier run, taken out again: the checkout must start as upstream's.
if [ -e "$SRC_DIR/.git" ] && git -C "$SRC_DIR" apply -R --check "$PATCH" 2>/dev/null; then
  git -C "$SRC_DIR" apply -R "$PATCH"
fi

log "Fetch pjproject ${PJ_VERSION} (${PJ_COMMIT})"
if [ -f "$SRC_DIR/aconfigure" ] && [ ! -e "$SRC_DIR/.git" ]; then
  echo "using the source in $SRC_DIR as it is (from a release's source archive)"
else
  [ -d "$SRC_DIR/.git" ] || git init -q "$SRC_DIR"
  git -C "$SRC_DIR" fetch --depth 1 https://github.com/pjsip/pjproject.git "$PJ_COMMIT"
  git -C "$SRC_DIR" checkout -q --detach FETCH_HEAD
fi
cd "$SRC_DIR"

if [ -e .git ]; then
  # The source archive below must be what gets built.
  if ! git diff --quiet HEAD; then
    echo "$SRC_DIR has local changes: commit or remove them first" >&2
    exit 1
  fi
  git apply "$PATCH"
elif [ ! -e pjsip/src/pjsip/sip_auth_sha256.h ]; then  # a release's source has it already
  patch -p1 < "$PATCH"
fi

log "config_site.h (minimal; most tuning is via ./configure)"
cat > pjlib/include/pj/config_site.h <<'EOF'
/* teaport-sip build config. Media clock rate (16 kHz) is set at runtime in the
   gateway (EpConfig.medConfig.clockRate), not here. */
#define PJMEDIA_HAS_VIDEO       0
/* Enable the WebRTC adaptive acoustic echo canceller (pjmedia_echo_create2 with
   PJMEDIA_ECHO_WEBRTC). Requires configure WITHOUT --disable-libwebrtc so the
   bundled third_party/webrtc AEC gets built and linked into libpjmedia. */
#define PJMEDIA_HAS_WEBRTC_AEC  1
#define PJSUA_MAX_CALLS         32
EOF

log "source archive and licenses"
# Into place last, so that an interrupted build leaves none beside older libraries.
DONE="$PREFIX/share/teaport-sip"
KEEP="$PREFIX/share/teaport-sip.new"
rm -rf "$DONE" "$KEEP"
mkdir -p "$KEEP/licenses"
if [ -e .git ]; then
  # Without the two codecs that are not built, whose terms are unclear.
  tree="$(export GIT_INDEX_FILE="$KEEP/index"
          git read-tree HEAD && git apply --cached "$PATCH" && git write-tree)"
  rm -f "$KEEP/index"
  git archive --format=tar.gz -o "$KEEP/pjproject-src.tar.gz" \
    --prefix=pjproject/pjlib/include/pj/ --add-file=pjlib/include/pj/config_site.h \
    --prefix=pjproject/ "$tree" -- . ':(exclude)third_party/g7221' ':(exclude)third_party/ilbc'
else
  make distclean >/dev/null 2>&1 || true
  tar -czf "$KEEP/pjproject-src.tar.gz" --transform 's,^\.,pjproject,' .
fi
cp COPYING                             "$KEEP/licenses/pjproject-GPL-2.0.txt"
cp third_party/srtp/LICENSE            "$KEEP/licenses/libsrtp.txt"
cp third_party/speex/COPYING           "$KEEP/licenses/speex.txt"
cp third_party/gsm/COPYRIGHT           "$KEEP/licenses/gsm.txt"
cp third_party/resample/COPYING        "$KEEP/licenses/resample-LGPL-2.1.txt"
cp third_party/webrtc/LICENSE          "$KEEP/licenses/webrtc.txt"
cp third_party/webrtc/PATENTS          "$KEEP/licenses/webrtc-PATENTS.txt"
cp third_party/webrtc/LICENSE_THIRD_PARTY "$KEEP/licenses/webrtc-third-party.txt"

log "configure (native, lean telephony, static libpjsua2)"
# NDEBUG, as pjproject's own release builds: some of its assertions can be reached by a
# caller, and must not take the gateway down.
export CFLAGS="-fPIC -O2 -DNDEBUG${EXTRA_CFLAGS:+ $EXTRA_CFLAGS}"
export CXXFLAGS="-fPIC -O2 -DNDEBUG${EXTRA_CFLAGS:+ $EXTRA_CFLAGS}"
if [ -n "${EXTRA_LDFLAGS:-}" ]; then export LDFLAGS="${LDFLAGS:+$LDFLAGS }$EXTRA_LDFLAGS"; fi
make distclean >/dev/null 2>&1 || true
./configure \
  --prefix="$PREFIX" \
  --disable-video \
  --disable-sound \
  --disable-speex-aec \
  --disable-libyuv \
  --disable-ssl \
  --disable-g7221-codec \
  --disable-ilbc-codec
# Notes:
#  - default static (.a) libs => self-contained gateway binary, no rpath/LD_LIBRARY_PATH fuss.
#  - --disable-sound => null audio device; we tap media via a custom AudioMediaPort, not ALSA.
#  - libwebrtc is now ENABLED (no --disable-libwebrtc): builds the bundled
#    third_party/webrtc adaptive AEC so the gateway can use
#    PJMEDIA_ECHO_WEBRTC. This is the heavy part of the compile (hence -j2).
#  - --disable-libyuv kept: the WebRTC *AEC* is audio-only and pulls in no libyuv.
#  - --disable-speex-aec kept: Speex AEC returned ENOTSUP (70012) here; WebRTC replaces it.
#  - Opus is AUTO-DETECTED from libopus-dev: expect it in the configure summary.
#  - ssl, G.722.1 and iLBC: see the top of this file.

log "build (make dep && make -j${JOBS})"
make dep
make -j"${JOBS}"

log "install to ${PREFIX}"
make install
mv "$KEEP" "$DONE"
touch "$DONE/pjproject-src.tar.gz"

log "test UAC (pjsua CLI) for test/run_direct_call.sh and test/run_reconnect.sh"
ls -1 "$SRC_DIR"/pjsip-apps/bin/pjsua-* 2>/dev/null || echo "  (pjsua sample not found — check build output)"
# Also as ${PREFIX}/bin/pjsua, so it lives (and is cached, in CI) with the install
# rather than only in the source tree.
for f in "$SRC_DIR"/pjsip-apps/bin/pjsua-*; do
  [ -x "$f" ] && install -D -m 0755 "$f" "${PREFIX}/bin/pjsua" && break
done

printf '\n\033[1;32mDone.\033[0m\n'
cat <<EOF
  pjproject:   ${PJ_VERSION}
  prefix:      ${PREFIX}
  link via pkg-config (static):
    export PKG_CONFIG_PATH="${PREFIX}/lib/pkgconfig:\${PKG_CONFIG_PATH:-}"
    pkg-config --cflags --libs --static libpjproject
  test UAC:    ${PREFIX}/bin/pjsua  (also ${SRC_DIR}/pjsip-apps/bin/pjsua-*)
EOF
