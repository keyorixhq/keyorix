#!/usr/bin/env bash
# verify-signed-checksums-selftest.sh: red/green test of the one-copy rule of verify-signed-checksums.sh.
#
#   scripts/airgap-proof/verify-signed-checksums-selftest.sh
#   VSC=/path/to/other/verify-signed-checksums.sh scripts/airgap-proof/verify-signed-checksums-selftest.sh
#
# A fake cosign accepts only the signed checksums.txt and, once it has accepted it, swaps a
# tampered checksums.txt into the download directory (the A-B-A of #5536). The tampered list pins
# the digest of a tampered binary that the attacker placed in the download directory. A verifier
# that opens checksums.txt again after cosign (names, `sha256sum -c`, the copy it hands on) trusts
# the tampered list; one that reads it once into a private copy does not.
# VSC overrides the script under test (used for the red proof against the pre-fix shape).
# Exit 0 only when every case passed. Needs bash, mktemp, sha256sum or shasum, cmp.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
VSC=${VSC:-$HERE/verify-signed-checksums.sh}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail=0
ok() { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*"; fail=1; }

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

printf 'good-binary\n' >"$WORK/good.bin"
printf 'evil-binary\n' >"$WORK/evil.bin"
printf '%s  keyorix_linux_amd64\n' "$(sha "$WORK/good.bin")" >"$WORK/signed.txt"
printf '%s  keyorix_linux_amd64\n' "$(sha "$WORK/evil.bin")" >"$WORK/tampered.txt"

# fake cosign: verify-blob accepts only the signed bytes; afterwards it swaps the tampered list into
# $FAKE_DL (the A-B-A window). Anything else is refused like cosign's "invalid signature".
cat >"$WORK/cosign" <<'SH'
#!/bin/sh
[ "$1" = verify-blob ] || exit 2
for last; do :; done
got=$( { sha256sum "$last" 2>/dev/null || shasum -a 256 "$last"; } | cut -d' ' -f1)
[ "$got" = "$FAKE_SIGNED_SHA256" ] || { echo "Error: fake cosign: invalid signature" >&2; exit 1; }
[ -z "${FAKE_SWAP_FROM:-}" ] || cp "$FAKE_SWAP_FROM" "$FAKE_DL/checksums.txt"
exit 0
SH
cat >"$WORK/curl" <<'SH'
#!/bin/sh
out= url=
while [ $# -gt 0 ]; do case $1 in -fsSLo) out=$2; shift 2 ;; *) url=$1; shift ;; esac; done
echo "$url" >>"$STUB_LOG"
cp "$STUB_SERVE/${url##*/}" "$out"
SH
chmod +x "$WORK/cosign" "$WORK/curl"

# run NAME LISTFILE-IN-DL SWAP-FROM|"" PREPLACED-BINARY|"": sets rc, DL, V
run() {
	name=$1; list=$2; swap=$3; pre=$4
	DL=$WORK/$name/dl; V=$WORK/$name/verified
	mkdir -p "$DL" "$WORK/$name/serve"
	cp "$list" "$DL/checksums.txt"
	echo sig >"$DL/checksums.txt.sig"
	echo pem >"$DL/checksums.txt.pem"
	cp "$WORK/good.bin" "$WORK/$name/serve/keyorix_linux_amd64"
	[ -z "$pre" ] || cp "$pre" "$DL/keyorix_linux_amd64"
	: >"$WORK/$name/curl.log"
	rc=0
	FAKE_SIGNED_SHA256=$(sha "$WORK/signed.txt") FAKE_SWAP_FROM=$swap FAKE_DL=$DL \
		CURL="$WORK/curl" STUB_LOG="$WORK/$name/curl.log" STUB_SERVE="$WORK/$name/serve" \
		"$VSC" --dl "$DL" --verified "$V" --cosign "$WORK/cosign" --identity id --issuer iss \
		--release-url https://example.invalid/rel >"$WORK/$name/out" 2>&1 || rc=$?
}

# control: nothing swapped, the binary is downloaded and matches
run control "$WORK/signed.txt" "" ""
if [ "$rc" = 0 ] && cmp -s "$V/checksums.txt" "$WORK/signed.txt" && cmp -s "$DL/keyorix_linux_amd64" "$WORK/good.bin"; then
	ok "control: signed list, no swap: accepted, binary fetched, verified copy is the signed bytes"
else
	bad "control: rc=$rc (expected 0 and the signed bytes in $V/checksums.txt)"; sed 's/^/     /' "$WORK/control/out" >&2
fi

# swap after cosign accepted, with the attacker's binary already in place: must be refused
run swap "$WORK/signed.txt" "$WORK/tampered.txt" "$WORK/evil.bin"
if [ "$rc" != 0 ] && [ ! -e "$V/checksums.txt" ]; then
	ok "swap after verify + planted binary: refused, no verified copy handed on"
else
	bad "swap after verify + planted binary: rc=$rc, verified copy present=$([ -e "$V/checksums.txt" ] && echo yes || echo no) (the tampered list was trusted)"
fi

# swap, nothing planted: the signed list steers the download, and the copy handed on is the signed one
run swapdl "$WORK/signed.txt" "$WORK/tampered.txt" ""
if [ "$rc" = 0 ] && cmp -s "$V/checksums.txt" "$WORK/signed.txt" && cmp -s "$DL/keyorix_linux_amd64" "$WORK/good.bin"; then
	ok "swap after verify, nothing planted: downloads follow the signed list, verified copy is the signed bytes"
else
	bad "swap after verify, nothing planted: rc=$rc, handed-on copy is $(cmp -s "$V/checksums.txt" "$WORK/signed.txt" && echo signed || echo NOT the signed bytes)"
fi

# a list the signature does not cover is refused before any download
run badsig "$WORK/tampered.txt" "" ""
if [ "$rc" != 0 ] && [ ! -s "$WORK/badsig/curl.log" ] && [ ! -e "$V/checksums.txt" ]; then
	ok "unsigned list: refused before any download"
else
	bad "unsigned list: rc=$rc, downloads=$(wc -l <"$WORK/badsig/curl.log")"
fi

if [ "$fail" = 0 ]; then echo "verify-signed-checksums selftest: all cases green"; else echo "verify-signed-checksums selftest: FAILED"; exit 1; fi
