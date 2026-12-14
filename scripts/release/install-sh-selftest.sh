#!/usr/bin/env bash
# scripts/release/install-sh-selftest.sh -- self-test of install.sh's version choice and cosign check
# (RELEASE-HONEST-1, F-07/F-08).
#
# No network, no real release, nothing installed outside a temp directory: install.sh runs under
# `env -i` with a PATH that holds only symlinks to the few tools it needs, a stub curl that serves a
# fixture release, and (per case) a stub cosign that records its arguments. What it calibrates, red
# AND green:
#   1. the identity handed to `cosign verify-blob` is the exact one for the tag being installed,
#      `.../release.yml@refs/tags/<tag>`, passed as --certificate-identity, never as a regexp; for the
#      latest release and for --version (with or without the v);
#   2. --version does not ask the GitHub API which release is latest, and every download URL names
#      that tag;
#   3. a --version that is not a release tag (a branch, a path, shell syntax, a missing value) and an
#      unknown option are refused before any download;
#   4. a failing cosign aborts and installs nothing; no cosign installs with a warning, and with
#      --require-signature aborts and installs nothing;
#   5. install.sh, SECURITY.md and the release checklist carry no --certificate-identity-regexp form.
#
# Usage: scripts/release/install-sh-selftest.sh   (exit 0 = all cases green)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
INSTALL="${INSTALL_SH:-$ROOT/install.sh}" # INSTALL_SH: run the cases against another installer (red proof on main)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <exit-status-of-the-case> (0 = pass)
    if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}
sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

LATEST_TAG=v1.2.3
REPO=keyorixhq/keyorix
IDENT="https://github.com/$REPO/.github/workflows/release.yml@refs/tags"

# the asset name install.sh derives from this host
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in x86_64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; *) echo "unsupported arch"; exit 3 ;; esac
ASSET="keyorix_${os}_${arch}"

# --- fixtures: one stub binary, its checksums.txt, the stub tools -----------------------------------
mkdir -p "$WORK/fixture"
printf '#!/bin/sh\necho "keyorix selftest fixture"\n' >"$WORK/fixture/keyorix.bin"
printf '%s  %s\n' "$(sha256_of "$WORK/fixture/keyorix.bin")" "$ASSET" >"$WORK/fixture/checksums.txt"

cat >"$WORK/stub-curl" <<'EOF'
#!/bin/sh
url=""; out=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        https://*) url="$1"; shift ;;
        *) shift ;;
    esac
done
echo "$url" >>"$STUB_DIR/urls"
case "$url" in
    */releases/latest) printf '{\n  "tag_name": "%s"\n}\n' "$STUB_LATEST" ;;
    */checksums.txt) cp "$STUB_FIXTURE/checksums.txt" "$out" ;;
    */checksums.txt.pem | */checksums.txt.sig) echo stub >"$out" ;;
    */keyorix_*) cp "${STUB_BIN:-$STUB_FIXTURE/keyorix.bin}" "$out" ;;
    *) exit 22 ;;
esac
EOF
# COSIGN_STUB_SWAP_FROM: right after accepting the blob (the last argument) the file at that path is
# replaced, as a same-user process racing the installer could (#5536 class)
cat >"$WORK/stub-cosign" <<'EOF'
#!/bin/sh
for a in "$@"; do printf '%s\n' "$a"; done >"$STUB_DIR/cosign.args"
for blob in "$@"; do :; done
{ sha256sum "$blob" 2>/dev/null || shasum -a 256 "$blob"; } | cut -d' ' -f1 >"$STUB_DIR/cosign.blobsha"
[ -z "${COSIGN_STUB_SWAP_FROM:-}" ] || cp "$COSIGN_STUB_SWAP_FROM" "$blob"
exit "${COSIGN_STUB_RC:-0}"
EOF
chmod +x "$WORK/stub-curl" "$WORK/stub-cosign"

mkbin() { # DIR [cosign]: a PATH directory with only what install.sh needs
    mkdir -p "$1"
    local t p
    for t in uname tr grep sed awk mktemp mv cp chmod rm cat shasum sha256sum dirname cut head; do
        p=$(command -v "$t" 2>/dev/null || true)
        case $p in /*) ln -sf "$p" "$1/$t" ;; esac
    done
    cp "$WORK/stub-curl" "$1/curl"
    if [ "${2:-}" = cosign ]; then cp "$WORK/stub-cosign" "$1/cosign"; fi
}
mkbin "$WORK/bin-nocosign"
mkbin "$WORK/bin-cosign" cosign

# run NAME BINDIR [VAR=value ...] [-- install.sh arguments]: sets IRC (exit status), IOUT (output
# file), SDIR (stub dir with urls and cosign.args) and IDIR (install dir)
run() {
    local name=$1 bindir=$2
    shift 2
    local -a envs=()
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do envs+=("$1"); shift; done
    [ $# -eq 0 ] || shift
    SDIR="$WORK/stub-$name"
    IDIR="$WORK/inst-$name"
    IOUT="$WORK/out-$name.txt"
    mkdir -p "$SDIR" "$IDIR"
    IRC=0
    env -i PATH="$bindir" HOME="$WORK" TMPDIR="$WORK" KEYORIX_INSTALL_DIR="$IDIR" STUB_DIR="$SDIR" \
        STUB_FIXTURE="$WORK/fixture" STUB_LATEST="$LATEST_TAG" ${envs[@]+"${envs[@]}"} \
        /bin/sh "$INSTALL" "$@" >"$IOUT" 2>&1 || IRC=$?
}
installed() { [ -x "$IDIR/keyorix" ]; }
no_network() { [ ! -e "$SDIR/urls" ]; }
# identity_is TAG: the cosign call carries `--certificate-identity <exact>` and no regexp form
identity_is() {
    [ -f "$SDIR/cosign.args" ] || return 1
    awk -v want="$IDENT/$1" 'p == "--certificate-identity" && $0 == want { ok = 1 } { p = $0 } END { exit !ok }' "$SDIR/cosign.args" || return 1
    ! grep -q -- '-regexp' "$SDIR/cosign.args"
}

# --- 1. exact identity -----------------------------------------------------------------------------
run latest "$WORK/bin-cosign" --
rc=0
[ "$IRC" -eq 0 ] || { cat "$IOUT"; rc=1; }
installed || rc=1
identity_is "$LATEST_TAG" || { cat "$SDIR/cosign.args" 2>/dev/null; rc=1; }
grep -q -- '--certificate-oidc-issuer' "$SDIR/cosign.args" || rc=1
check "latest release: cosign gets --certificate-identity $IDENT/<latest tag>, no regexp, binary installed" "$rc"

run pinned "$WORK/bin-cosign" -- --version v0.96.3
rc=0
[ "$IRC" -eq 0 ] || { cat "$IOUT"; rc=1; }
installed || rc=1
identity_is v0.96.3 || { cat "$SDIR/cosign.args" 2>/dev/null; rc=1; }
check "--version v0.96.3: the identity names that tag, not the latest one" "$rc"

rc=0
grep -q 'api.github.com' "$SDIR/urls" && { echo "  --version asked the API for the latest release"; rc=1; }
grep -v -e '/download/v0.96.3/' "$SDIR/urls" && { echo "  a download URL does not name v0.96.3"; rc=1; }
check "--version never asks which release is latest; every download URL names the requested tag" "$rc"

run pinned-nov "$WORK/bin-cosign" -- --version=0.96.3
rc=0
[ "$IRC" -eq 0 ] || rc=1
identity_is v0.96.3 || rc=1
check "--version=0.96.3 (no v) is the same release as v0.96.3" "$rc"

# --- 3. refused before any download ----------------------------------------------------------------
n=0
for bad in main v1.2 'v1.2.3/../x' 'v1.2.3;id' 'v1.2.3 x' ''; do
    n=$((n + 1))
    run "badver$n" "$WORK/bin-cosign" -- --version "$bad"
    rc=0
    [ "$IRC" -ne 0 ] || rc=1
    no_network || rc=1
    installed && rc=1
    grep -q 'Invalid --version' "$IOUT" || { cat "$IOUT"; rc=1; }
    check "--version '$bad' is refused before any download" "$rc"
done

run noval "$WORK/bin-cosign" -- --version
rc=0
[ "$IRC" -ne 0 ] || rc=1
no_network || rc=1
grep -q -- '--version needs' "$IOUT" || rc=1
check "--version without a value is refused" "$rc"

run unknown "$WORK/bin-cosign" -- --nope
rc=0
[ "$IRC" -ne 0 ] || rc=1
no_network || rc=1
grep -q 'Unknown option' "$IOUT" || rc=1
check "an unknown option is refused" "$rc"

# --- 4. cosign failure, absence, --require-signature -----------------------------------------------
run cosign-fails "$WORK/bin-cosign" COSIGN_STUB_RC=1 --
rc=0
[ "$IRC" -ne 0 ] || rc=1
installed && { echo "  installed after a failed signature check"; rc=1; }
grep -q 'verification FAILED' "$IOUT" || rc=1
check "a failing cosign verification aborts and installs nothing" "$rc"

run nocosign "$WORK/bin-nocosign" --
rc=0
[ "$IRC" -eq 0 ] || { cat "$IOUT"; rc=1; }
installed || rc=1
grep -q 'cosign is not installed' "$IOUT" || rc=1
check "no cosign: installs with a visible warning (default behaviour kept)" "$rc"

run nocosign-req "$WORK/bin-nocosign" -- --require-signature
rc=0
[ "$IRC" -ne 0 ] || rc=1
installed && { echo "  installed without a signature check"; rc=1; }
grep -q -- '--require-signature' "$IOUT" || rc=1
check "--require-signature without cosign aborts and installs nothing" "$rc"

run cosign-req "$WORK/bin-cosign" -- --require-signature --version v0.96.3
rc=0
[ "$IRC" -eq 0 ] || { cat "$IOUT"; rc=1; }
installed || rc=1
identity_is v0.96.3 || rc=1
check "--require-signature with cosign installs after the exact-identity check" "$rc"

# --- 4b. checksums.txt is read once (#5536 class) ----------------------------------------------------
# The downloaded binary is not the released one. The signed checksums.txt lists the released digest;
# the stub cosign accepts it and then swaps in a list that names the tampered binary's digest. An
# installer that reads the file again after the signature check installs the tampered binary.
printf '#!/bin/sh\necho "tampered"\n' >"$WORK/fixture/tampered.bin"
printf '%s  %s\n' "$(sha256_of "$WORK/fixture/tampered.bin")" "$ASSET" >"$WORK/fixture/checksums-tampered.txt"
run swap-after "$WORK/bin-cosign" STUB_BIN="$WORK/fixture/tampered.bin" COSIGN_STUB_SWAP_FROM="$WORK/fixture/checksums-tampered.txt" --
rc=0
[ "$IRC" -ne 0 ] || { echo "  exit 0: the tampered binary passed"; rc=1; }
installed && { echo "  the tampered binary was installed"; rc=1; }
grep -q 'Checksum mismatch' "$IOUT" || { cat "$IOUT"; rc=1; }
check "checksums.txt swapped right after cosign accepted it: the listing used is the verified one, the tampered binary is refused" "$rc"
# green control: the same run without the swap installs the released binary
run swap-control "$WORK/bin-cosign" --
rc=0
[ "$IRC" -eq 0 ] || { cat "$IOUT"; rc=1; }
installed || rc=1
# cosign must be handed the downloaded bytes exactly (a lost final newline would fail every real signature)
[ "$(cat "$SDIR/cosign.blobsha")" = "$(sha256_of "$WORK/fixture/checksums.txt")" ] || { echo "  cosign was given other bytes than the downloaded checksums.txt"; rc=1; }
check "control: no swap, signed checksums.txt (byte-identical to the download), released binary installs" "$rc"

# --- 5. no regexp identity form left in what customers copy ---------------------------------------
rc=0
for f in "$INSTALL" "$ROOT/SECURITY.md" "$ROOT/docs/releases/RELEASE-CHECKLIST.md"; do
    if grep -n -- '--certificate-identity-regexp' "$f"; then echo "  regexp identity in $f"; rc=1; fi
done
check "install.sh, SECURITY.md and the release checklist use no --certificate-identity-regexp" "$rc"

[ "$FAILS" -eq 0 ] || { echo "install.sh selftest: $FAILS case(s) failed"; exit 1; }
echo "install.sh selftest: all cases green"
