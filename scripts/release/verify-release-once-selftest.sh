#!/usr/bin/env bash
# scripts/release/verify-release-once-selftest.sh -- verify-release.sh reads checksums.txt ONCE
# (RELEASE-SCRIPTS-ONCE-1, the shell twin of #5536 / #5542).
#
# The bug class: the signature was checked on one read of checksums.txt and the listing, the
# per-file hashes and the offline signature check came from other reads, so a file swapped between
# the reads (A, then B, then A again) printed "SIGNATURE VERIFIED" next to hashes of a different list.
# The fix copies the file ONCE into the private work dir and uses only that copy for every read.
#
# No network, nothing outside a temp dir: verify-release.sh runs --offline on a fixture release
# directory, with a stub cosign and a stub hash tool first on PATH. What it calibrates, red AND green:
#   1. no swap: every check passes, cosign is handed a private (mode 600) copy of the listing;
#   2. the file is swapped AFTER cosign verify-blob returns: the later signature check (openssl)
#      still sees the bytes cosign verified;
#   3. the file is swapped between the listing check and the first per-file hash and swapped back
#      before cosign runs (A-B-A): the tampered SBOM is NOT reported as matching, because the
#      per-file hashes come from the bytes cosign verified.
#
# Usage: scripts/release/verify-release-once-selftest.sh   (exit 0 = all cases green)
# VERIFY_RELEASE_SH=<path> runs the cases against another copy of the script (red proof on main).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY="${VERIFY_RELEASE_SH:-$HERE/verify-release.sh}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <exit-status-of-the-case> (0 = pass)
    if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}

REAL_SHA=$(command -v sha256sum || command -v shasum || true)
[ -n "$REAL_SHA" ] || { echo "selftest: needs sha256sum or shasum" >&2; exit 3; }
command -v openssl >/dev/null || { echo "selftest: needs openssl" >&2; exit 3; }
command -v jq >/dev/null || { echo "selftest: needs jq" >&2; exit 3; }
hash_of() { if [ "${REAL_SHA##*/}" = shasum ]; then "$REAL_SHA" -a 256 "$1" | cut -d' ' -f1; else "$REAL_SHA" "$1" | cut -d' ' -f1; fi; }

TAG=v0.96.3
IDENTITY="https://github.com/keyorixhq/keyorix/.github/workflows/release.yml@refs/tags/$TAG"
TAMPERED=keyorix-migrate_darwin_amd64_sbom.cdx.json # the first SBOM the script hashes

# --- fixture release: 29 files, checksums.txt (A), a tampered variant (B), a real throwaway cert ----
FIX="$WORK/fixture"
mkdir -p "$FIX"
names=(
    keyorix-migrate_darwin_amd64 keyorix-migrate_darwin_arm64 keyorix-migrate_linux_amd64 keyorix-migrate_linux_arm64
    keyorix-server-airgap_linux_amd64 keyorix-server-airgap_linux_arm64
    keyorix-server_darwin_amd64 keyorix-server_darwin_arm64 keyorix-server_linux_amd64 keyorix-server_linux_arm64
    keyorix_darwin_amd64 keyorix_darwin_arm64 keyorix_linux_amd64 keyorix_linux_arm64
)
for b in "${names[@]}"; do
    printf 'binary %s\n' "$b" >"$FIX/$b"
    printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"%s"}]}\n' "$b" >"$FIX/${b}_sbom.cdx.json"
done
printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"frontend"}]}\n' >"$FIX/keyorix-server_frontend_sbom.cdx.json"
cp "$FIX/$TAMPERED" "$WORK/$TAMPERED.orig"

list_of() { # DIR -> "<sha256>  <name>" for the 29 files, sorted by name
    local f
    for f in "$1"/keyorix*; do [ -f "$f" ] && printf '%s  %s\n' "$(hash_of "$f")" "${f##*/}"; done | sort -k2
}
list_of "$FIX" >"$WORK/manifest-A.txt" # what the release signed: the genuine files
# the attacker replaces one SBOM and lists the replacement's hash in a manifest of his own
printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"evil"}]}\n' >"$FIX/$TAMPERED"
list_of "$FIX" >"$WORK/manifest-B.txt"
cmp -s "$WORK/manifest-A.txt" "$WORK/manifest-B.txt" && { echo "selftest: fixture A and B are equal" >&2; exit 3; }
HASH_A=$(hash_of "$WORK/manifest-A.txt")

# a throwaway certificate whose SAN is the release identity, and a signature over A with its key
cat >"$WORK/cert.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = selftest
[v3]
subjectAltName = URI:$IDENTITY
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -config "$WORK/cert.cnf" \
    -keyout "$WORK/key.pem" -out "$FIX/checksums.txt.pem" 2>/dev/null
openssl dgst -sha256 -sign "$WORK/key.pem" "$WORK/manifest-A.txt" | openssl base64 -A >"$FIX/checksums.txt.sig"

# --- stub tools --------------------------------------------------------------------------------------
mkdir -p "$WORK/shim"
# cosign: "verifies" only a blob whose bytes are the signed list A. It records what it was handed.
# COSIGN_SWAP=after-verify -> replace the release's checksums.txt with B once it has verified (swap after the check)
# COSIGN_SWAP=back         -> put A back before it looks at the blob (the swap-back of an A-B-A)
cat >"$WORK/shim/cosign" <<'EOF'
#!/bin/sh
if [ "$1" = version ]; then echo "GitVersion:    v3.0.6"; exit 0; fi
[ "$1" = verify-blob ] || { echo "stub cosign: unexpected $1" >&2; exit 2; }
for blob; do :; done # the blob is the last argument
[ "${COSIGN_SWAP:-}" = back ] && cp "$STUB_A" "$STUB_SRC"
h() { if [ "${STUB_HASH##*/}" = shasum ]; then "$STUB_HASH" -a 256 "$1"; else "$STUB_HASH" "$1"; fi | cut -d' ' -f1; }
got=$(h "$blob")
{ printf 'blob=%s\n' "$blob"; printf 'mode=%s\n' "$(ls -l "$blob" | cut -c1-10)"; printf 'sha=%s\n' "$got"; } >"$STUB_DIR/cosign.seen"
if [ "$got" != "$STUB_HASH_A" ]; then echo "stub cosign: blob is not the signed list" >&2; exit 1; fi
[ "${COSIGN_SWAP:-}" = after-verify ] && cp "$STUB_B" "$STUB_SRC"
exit 0
EOF
# hash tool: hashing the TAMPERED sbom is the moment the attacker swaps in B (swap before the per-file reads)
for t in sha256sum shasum; do
    cat >"$WORK/shim/$t" <<'EOF'
#!/bin/sh
for f; do :; done
case "$f" in */"$STUB_TAMPERED") [ "${HASH_SWAP:-}" = 1 ] && cp "$STUB_B" "$STUB_SRC" ;; esac
exec "$STUB_REAL_SHA" "$@"
EOF
done
chmod +x "$WORK/shim/cosign" "$WORK/shim/sha256sum" "$WORK/shim/shasum"

# run NAME [VAR=value ...]: runs verify-release.sh on a fresh copy of the release; sets VOUT, SDIR, SRC
run() {
    local name=$1
    shift
    local assets="$WORK/assets-$name"
    SDIR="$WORK/stub-$name"
    VOUT="$WORK/out-$name.txt"
    SRC="$assets/checksums.txt"
    mkdir -p "$assets" "$SDIR"
    cp "$FIX"/keyorix* "$assets/"
    cp "$FIX/checksums.txt.pem" "$FIX/checksums.txt.sig" "$assets/"
    cp "$WORK/manifest-A.txt" "$SRC"
    # the files on disk are the tampered ones in the swap cases and the genuine ones otherwise
    case $name in noswap* | swap-after*) cp "$WORK/$TAMPERED.orig" "$assets/$TAMPERED" ;; esac
    env PATH="$WORK/shim:$PATH" TMPDIR="$WORK" STUB_DIR="$SDIR" STUB_SRC="$SRC" STUB_A="$WORK/manifest-A.txt" \
        STUB_B="$WORK/manifest-B.txt" STUB_HASH="$REAL_SHA" STUB_REAL_SHA="$REAL_SHA" STUB_HASH_A="$HASH_A" \
        STUB_TAMPERED="$TAMPERED" "$@" \
        bash "$VERIFY" --offline --assets-dir "$assets" --no-gh --skip-images --skip-charts "$TAG" >"$VOUT" 2>&1 || true # the exit status is the summary's; each case reads the result lines
}
# status ID: the status word of the result line for ID ("" when there is none)
status() { awk -v id="$1" '$2 == id { print $1; exit }' "$VOUT"; }
seen() { sed -n "s/^$1=//p" "$SDIR/cosign.seen"; }

# --- 1. no swap: green, and cosign gets a private copy -------------------------------------------------
run noswap
rc=0
[ "$(status release.signature.cosign)" = PASS ] || { cat "$VOUT"; rc=1; }
[ "$(status release.checksums.sboms)" = PASS ] || rc=1
[ "$(status release.signature.offline)" = PASS ] || rc=1
check "no swap: signature, SBOM hashes and the offline signature check all pass" "$rc"

rc=0
[ "$(seen sha)" = "$HASH_A" ] || { echo "  cosign was handed other bytes than the signed list"; rc=1; }
[ "$(seen mode)" = "-rw-------" ] || { echo "  cosign was handed a file with mode '$(seen mode)', want -rw-------"; rc=1; }
[ "$(seen blob)" != "$SRC" ] || { echo "  cosign was handed the release directory's own checksums.txt, not a private copy"; rc=1; }
check "cosign verify-blob gets a private mode-600 copy of checksums.txt, not the original path" "$rc"

# --- 2. swapped after verify-blob returns --------------------------------------------------------------
run swap-after COSIGN_SWAP=after-verify
rc=0
[ "$(status release.signature.cosign)" = PASS ] || { cat "$VOUT"; rc=1; }
[ "$(status release.signature.offline)" = PASS ] || { echo "  the offline signature check read a different checksums.txt than cosign verified"; rc=1; }
check "checksums.txt swapped after cosign verify-blob: later reads still see the verified bytes" "$rc"

# --- 3. A-B-A: swapped before the per-file reads, swapped back before cosign -----------------------------
run swap-between COSIGN_SWAP=back HASH_SWAP=1
rc=0
[ "$(status release.signature.cosign)" = PASS ] || { cat "$VOUT"; rc=1; } # cosign sees A, so it passes: the point is what the hashes were compared with
[ "$(status release.checksums.sboms)" = FAIL ] || { echo "  the tampered SBOM was reported as matching a list the signature does not cover"; rc=1; }
check "checksums.txt swapped between the listing and a per-file read (A-B-A): the tampered SBOM is refused" "$rc"

[ "$FAILS" -eq 0 ] || { echo "verify-release once selftest: $FAILS case(s) failed"; exit 1; }
echo "verify-release once selftest: all cases green"
