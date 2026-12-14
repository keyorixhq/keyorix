#!/usr/bin/env bash
# prepare-connected-once-selftest.sh: prepare-connected.sh reads checksums.txt ONCE
# (RELEASE-SCRIPTS-ONCE-1, the shell twin of #5536).
#
#   scripts/airgap-proof/prepare-connected-once-selftest.sh
#
# The bug class: cosign verify-blob, checksum-names.sh and `sha256sum -c` each opened
# $W/dl/checksums.txt on their own, so a file swapped between them (A, B, A) was verified as A
# and then used as B. The script now copies it once (mode 600) and every step reads that copy.
#
# No network and no real release: the real prepare-connected.sh runs steps 1 and 2 against a fixture
# release with a stub curl, a stub cosign (it "verifies" only the signed list A) and a stub git that
# stops the run at step 3 and leaves a marker. Red AND green:
#   1. no swap: step 3 is reached, and cosign was handed a private mode-600 copy of the signed bytes;
#   2. the download is swapped after cosign verified it: the tampered file is refused by `sha256sum -c`,
#      step 3 is not reached;
#   3. the download is swapped between the name list and the hash check (during the downloads): same.
# PREPARE_CONNECTED_SH=<path> runs the cases against another copy (red proof on main); the copy must
# sit next to checksum-names.sh, so the harness copies it into a scratch directory with its helpers.
# Needs bash, coreutils and sha256sum or shasum (no openssl, no network).
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <exit status of the case> (0 = pass)
	if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}

REAL_SHA=$(command -v sha256sum || command -v shasum || true)
[ -n "$REAL_SHA" ] || { echo "selftest: needs sha256sum or shasum" >&2; exit 3; }
hash_of() { if [ "${REAL_SHA##*/}" = shasum ]; then "$REAL_SHA" -a 256 "$1" | cut -d' ' -f1; else "$REAL_SHA" "$1" | cut -d' ' -f1; fi; }

# the script under test, next to its helper, in a scratch directory
KIT="$WORK/kit"
mkdir -p "$KIT"
cp "$HERE/checksum-names.sh" "$KIT/checksum-names.sh"
cp "${PREPARE_CONNECTED_SH:-$HERE/prepare-connected.sh}" "$KIT/prepare-connected.sh"

# --- fixture release: genuine file G, attacker's file T, lists A (signed, names G) and B (names T) ----
FIX="$WORK/fixture"
mkdir -p "$FIX/genuine" "$FIX/tampered"
printf 'genuine binary\n' >"$FIX/genuine/keyorix_linux_amd64"
printf 'tampered binary\n' >"$FIX/tampered/keyorix_linux_amd64"
printf '%s  keyorix_linux_amd64\n' "$(hash_of "$FIX/genuine/keyorix_linux_amd64")" >"$FIX/list-A.txt"
printf '%s  keyorix_linux_amd64\n' "$(hash_of "$FIX/tampered/keyorix_linux_amd64")" >"$FIX/list-B.txt"
printf 'sig\n' >"$FIX/checksums.txt.sig"
printf 'pem\n' >"$FIX/checksums.txt.pem"
HASH_A=$(hash_of "$FIX/list-A.txt")

# --- stub tools -----------------------------------------------------------------------------------------
mkdir -p "$WORK/shim"
# curl -fsSLo OUT URL: serves the fixture; STUB_SERVE picks the genuine or the tampered binary.
# CURL_SWAP=1: the first download of a release file (after the name list was made) swaps in list B.
cat >"$WORK/shim/curl" <<'EOF'
#!/bin/sh
out=$2
url=$3
f=${url##*/}
case $f in
checksums.txt) cp "$STUB_FIX/list-A.txt" "$out" ;;
checksums.txt.sig | checksums.txt.pem) cp "$STUB_FIX/$f" "$out" ;;
*)
	cp "$STUB_FIX/$STUB_SERVE/$f" "$out"
	[ "${CURL_SWAP:-}" != 1 ] || cp "$STUB_FIX/list-B.txt" "$STUB_W/dl/checksums.txt"
	;;
esac
EOF
# cosign verify-blob: "verifies" only the signed list A; records what it was handed
# COSIGN_SWAP=1: after verifying, the download is replaced by list B
cat >"$WORK/shim/cosign" <<'EOF'
#!/bin/sh
for blob; do :; done
got=$("$STUB_HASH" "$blob" | cut -d' ' -f1)
{ printf 'blob=%s\n' "$blob"; printf 'mode=%s\n' "$(ls -l "$blob" | cut -c1-10)"; printf 'sha=%s\n' "$got"; } >"$STUB_DIR/cosign.seen"
[ "$got" = "$STUB_HASH_A" ] || { echo "stub cosign: blob is not the signed list" >&2; exit 1; }
[ "${COSIGN_SWAP:-}" != 1 ] || cp "$STUB_FIX/list-B.txt" "$STUB_W/dl/checksums.txt"
exit 0
EOF
# git: step 3 is as far as this test goes
cat >"$WORK/shim/git" <<'EOF'
#!/bin/sh
echo reached >"$STUB_DIR/step3"
exit 99
EOF
# sha256sum: the pinned-cosign check (`-c -`) passes for the stub; everything else is the real tool
cat >"$WORK/shim/sha256sum" <<'EOF'
#!/bin/sh
[ "$1 $2" = "-c -" ] && { cat >/dev/null; echo "stub: pinned cosign accepted"; exit 0; }
case "$STUB_HASH" in
*/shasum) exec "$STUB_HASH" -a 256 "$@" ;;
*) exec "$STUB_HASH" "$@" ;;
esac
EOF
chmod +x "$WORK/shim/curl" "$WORK/shim/cosign" "$WORK/shim/git" "$WORK/shim/sha256sum"

# run NAME SERVE [VAR=value ...]: sets PRC, POUT, SDIR, PW (the script's work dir)
run() {
	local name=$1 serve=$2
	shift 2
	SDIR="$WORK/stub-$name"
	POUT="$WORK/out-$name.txt"
	PW="$WORK/w-$name"
	mkdir -p "$SDIR" "$PW/tools"
	cp "$WORK/shim/cosign" "$PW/tools/cosign"
	PRC=0
	env PATH="$WORK/shim:$PATH" AIRGAP_W="$PW" STUB_DIR="$SDIR" STUB_FIX="$FIX" STUB_SERVE="$serve" STUB_W="$PW" \
		STUB_HASH="$REAL_SHA" STUB_HASH_A="$HASH_A" "$@" \
		bash "$KIT/prepare-connected.sh" --tag v0.97.0 --out "$WORK/carry-$name" >"$POUT" 2>&1 || PRC=$?
}
seen() { sed -n "s/^$1=//p" "$SDIR/cosign.seen"; }
reached_step3() { [ -f "$SDIR/step3" ]; }

# --- 1. no swap -------------------------------------------------------------------------------------------
run noswap genuine
rc=0
reached_step3 || { tail -n 8 "$POUT"; rc=1; }
check "no swap: the names and hashes are accepted and the run reaches step 3" "$rc"

rc=0
[ "$(seen sha)" = "$HASH_A" ] || { echo "  cosign was handed other bytes than the signed list"; rc=1; }
[ "$(seen mode)" = "-rw-------" ] || { echo "  cosign was handed a file with mode '$(seen mode)', want -rw-------"; rc=1; }
case $(seen blob) in checksums.txt | */dl/checksums.txt) echo "  cosign verified the downloaded checksums.txt itself, not a private copy"; rc=1 ;; esac
check "cosign verify-blob gets a private mode-600 copy, not the downloaded checksums.txt" "$rc"

# --- 2. swapped after cosign verified ---------------------------------------------------------------------
run swap-after tampered COSIGN_SWAP=1
rc=0
[ "$PRC" -ne 0 ] || { echo "  the run succeeded"; rc=1; }
! reached_step3 || { echo "  the tampered file passed the hash check against a list the signature does not cover"; rc=1; }
check "checksums.txt swapped after cosign verified it: the tampered file is refused (sha256sum -c)" "$rc"

# --- 3. swapped while the files are downloaded -------------------------------------------------------------
run swap-between tampered CURL_SWAP=1
rc=0
[ "$PRC" -ne 0 ] || { echo "  the run succeeded"; rc=1; }
! reached_step3 || { echo "  the tampered file passed the hash check against a list the signature does not cover"; rc=1; }
check "checksums.txt swapped between the name list and the hash check: the tampered file is refused" "$rc"

[ "$FAILS" -eq 0 ] || { echo "prepare-connected once selftest: $FAILS case(s) failed"; exit 1; }
echo "prepare-connected once selftest: all cases green"
