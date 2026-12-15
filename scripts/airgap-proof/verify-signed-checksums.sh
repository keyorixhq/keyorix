#!/usr/bin/env bash
# verify-signed-checksums.sh: steps 1-2 of prepare-connected.sh, as one script so they can be tested.
# Verifies the keyless cosign signature of a downloaded checksums.txt, only then trusts the names it
# lists (checksum-names.sh), downloads the files that are missing and checks each against the list.
#
#   verify-signed-checksums.sh --dl DIR --verified DIR --cosign PATH --identity ID --issuer URL --release-url URL
#
#   --dl DIR        holds checksums.txt, checksums.txt.sig, checksums.txt.pem (already downloaded);
#                   the listed files are downloaded into it
#   --verified DIR  new (0700) directory that receives the one private copy of checksums.txt that was
#                   verified, listed and hashed against, its signature and certificate, and ONE copy of
#                   every file it lists, hashed in place. Later steps run, bundle and carry those
#                   copies, never the files in --dl. It is removed again when the run fails.
# Environment: CURL (default curl) fetches "<release-url>/<name>".
# checksums.txt, its signature and its certificate are each read from --dl exactly once, into a
# private (0700) work directory; the signature check, the name list and the digest check all use
# that copy, so a file swapped in --dl after the copy cannot change what was verified. Each listed
# file is likewise read from --dl exactly once (into --verified) and the digest is checked on that
# copy, so a file swapped in --dl between the check and its later use cannot reach the carry bundle.
# Exit 0 only when the signature verified and every listed file matches its digest.
set -euo pipefail

say() { printf '%s verify-signed-checksums: %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CURL=${CURL:-curl}
DL='' VERIFIED='' COSIGN='' ID='' ISS='' REL=''
while [ $# -gt 0 ]; do
	case $1 in
	--dl) DL=$2; shift 2 ;;
	--verified) VERIFIED=$2; shift 2 ;;
	--cosign) COSIGN=$2; shift 2 ;;
	--identity) ID=$2; shift 2 ;;
	--issuer) ISS=$2; shift 2 ;;
	--release-url) REL=$2; shift 2 ;;
	*) echo "verify-signed-checksums: unknown flag $1" >&2; exit 2 ;;
	esac
done
[ -d "$DL" ] && [ -n "$VERIFIED" ] && [ -n "$COSIGN" ] && [ -n "$ID" ] && [ -n "$ISS" ] && [ -n "$REL" ] ||
	{ echo "usage: verify-signed-checksums.sh --dl DIR --verified DIR --cosign PATH --identity ID --issuer URL --release-url URL" >&2; exit 2; }
[ ! -e "$VERIFIED" ] || { echo "verify-signed-checksums: $VERIFIED exists; it must be new" >&2; exit 2; }

sum_check() { # LIST: check the files in the current directory against LIST
	if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$1"; else shasum -a 256 -c "$1"; fi
}

PRIV=$(mktemp -d)
MADE='' DONE=''
# a failed run leaves no --verified directory: nothing half-verified can be picked up later
cleanup() { rm -rf "$PRIV"; if [ -n "$MADE" ] && [ -z "$DONE" ]; then rm -rf "$VERIFIED"; fi; }
trap cleanup EXIT
chmod 700 "$PRIV"
own_copy() { (umask 077 && cat "$1" >"$2"); }
own_copy "$DL/checksums.txt" "$PRIV/checksums.txt"
own_copy "$DL/checksums.txt.sig" "$PRIV/checksums.txt.sig"
own_copy "$DL/checksums.txt.pem" "$PRIV/checksums.txt.pem"

say "verify the cosign signature of checksums.txt"
(
	cd "$PRIV"
	"$COSIGN" verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
		--certificate-identity "$ID" --certificate-oidc-issuer "$ISS" checksums.txt
)

say "names listed in the verified checksums.txt"
"$HERE/checksum-names.sh" "$PRIV/checksums.txt" >"$PRIV/names"
while IFS= read -r f; do
	[ -s "$DL/$f" ] || { say "download $f"; "$CURL" -fsSLo "$DL/$f" "$REL/$f"; }
done <"$PRIV/names"
mkdir -m 700 "$VERIFIED"
MADE=1
say "copy every listed file once into $VERIFIED and check THAT copy against the same copy of checksums.txt"
while IFS= read -r f; do own_copy "$DL/$f" "$VERIFIED/$f"; done <"$PRIV/names"
(cd "$VERIFIED" && sum_check "$PRIV/checksums.txt")
own_copy "$PRIV/checksums.txt" "$VERIFIED/checksums.txt"
own_copy "$PRIV/checksums.txt.sig" "$VERIFIED/checksums.txt.sig"
own_copy "$PRIV/checksums.txt.pem" "$VERIFIED/checksums.txt.pem"
DONE=1
say "done: the verified list and the files it pins are in $VERIFIED (use those, never $DL)"
