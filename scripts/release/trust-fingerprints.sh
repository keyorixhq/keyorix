#!/bin/sh
# trust-fingerprints.sh -- compare the fingerprints of the release trust keys a build embeds with
# a reference copy kept outside this repository (TRUST-FP-CHECK-1; docs/operations/
# trust-key-custody.md "Fingerprint reference"). `make trust-keys-check` proves the keys are
# well formed; this proves they are the keys the custodian recorded at the key ceremony, so a
# key line swapped in the repository (or in a make variable) cannot reach a release unnoticed.
#
#   scripts/release/trust-fingerprints.sh print
#   scripts/release/trust-fingerprints.sh notes
#   scripts/release/trust-fingerprints.sh check [REF]
#
# The keys: TRUST_UPDATE_KEYS and TRUST_LICENSE_KEYS when set (the Makefile passes the lists it
# embeds, an empty value meaning no key), otherwise the files ${TRUST_KEYS_DIR:-deploy/trust}/
# update.pub and license.pub, read with `trust-keys.sh spec --release` (a line that spec would
# drop is an error). The fingerprint is pkg/trust.Fingerprint (SHA-256 of the raw 32-byte public
# key, 64 lowercase hex digits), computed by scripts/release/trustfp; there is no second digest
# here.
#
# print  one "<purpose> <key-id> <fingerprint>" line per key on stdout: the reference format.
# notes  the same lines as a Markdown block for the release notes and the security page.
# check  compares the keys with REF, or with the file TRUST_FINGERPRINTS_REF when REF is not
#        given. REF holds "<purpose> <key-id> <fingerprint>" lines; "#" starts a comment, blank
#        lines are skipped, blanks around a line, a CRLF line end and a UTF-8 byte-order mark at
#        the start of the file are removed (the copy may have travelled through another OS).
#        Fails, naming the key-id, for a key with no reference line, a reference line with no
#        key, a fingerprint that differs, and for a reference line that is not three fields, a
#        purpose other than update or license, a bad key-id, a fingerprint that is not 64
#        lowercase hex digits or a repeated purpose and key-id; also for a REF that is missing,
#        unreadable or holds no line. Without any reference it prints an UNVERIFIED banner and
#        exits 0, unless TRUST_FINGERPRINTS_REQUIRED=1, which makes that an error.
#
# Exit: 0 ok (or unverified and not required); 1 check failed (printed, with what to do);
# 2 usage error.
set -u
# One dialect, as trust-keys.sh: ASCII bytes under any sh and awk, no pipeline into a loop.
LC_ALL=C
export LC_ALL

log() { printf 'trust-fingerprints: %s\n' "$*" >&2; }

usage() {
	log "usage: trust-fingerprints.sh print | notes | check [REF]"
	exit 2
}

here=$(cd "$(dirname "$0")" && pwd) || exit 1
root=$(cd "$here/../.." && pwd) || exit 1

# spec_of PURPOSE: the embedded key list of PURPOSE (see the header); exit status 1 when the key
# file cannot be read as the release reads it.
spec_of() {
	case $1 in
	update) set -- update "${TRUST_UPDATE_KEYS-}" "${TRUST_UPDATE_KEYS+set}" ;;
	license) set -- license "${TRUST_LICENSE_KEYS-}" "${TRUST_LICENSE_KEYS+set}" ;;
	esac
	if [ -n "$3" ]; then
		printf '%s\n' "$2"
		return 0
	fi
	sh "$here/trust-keys.sh" spec --release "${TRUST_KEYS_DIR:-deploy/trust}/$1.pub"
}

# fingerprints: the "<purpose> <key-id> <fingerprint>" lines of the embedded keys, or exit 1.
fingerprints() {
	upd=$(spec_of update) || {
		log "FAIL: cannot read the update keys"
		exit 1
	}
	lic=$(spec_of license) || {
		log "FAIL: cannot read the license keys"
		exit 1
	}
	klist=$(go -C "$root" run ./scripts/release/trustfp update "$upd" license "$lic") || {
		log "FAIL: cannot compute the key fingerprints (scripts/release/trustfp, above)"
		exit 1
	}
}

case "${1:-}" in
print)
	[ $# -eq 1 ] || usage
	fingerprints
	[ -z "$klist" ] || printf '%s\n' "$klist"
	;;
notes)
	[ $# -eq 1 ] || usage
	fingerprints
	if [ -z "$klist" ]; then
		log "FAIL: no trust key to list: the build embeds neither an update nor a license key"
		exit 1
	fi
	printf '%s\n' "### Release trust keys" "" \
		"The update bundle and license signing public keys this release embeds. Fingerprint: SHA-256" \
		"of the raw 32-byte Ed25519 public key. Compare with \`keyorix trust list\` on the installed binary." \
		"" '```' "# purpose key-id fingerprint" "$klist" '```'
	;;
check)
	[ $# -le 2 ] || usage
	ref=${2:-${TRUST_FINGERPRINTS_REF:-}}
	fingerprints
	if [ -z "$ref" ]; then
		if [ "${TRUST_FINGERPRINTS_REQUIRED:-}" = 1 ]; then
			log "FAIL: no out-of-band fingerprint reference, and TRUST_FINGERPRINTS_REQUIRED=1."
			log "  Pass TRUST_FINGERPRINTS_REF=<file> with the fingerprints recorded at the key ceremony"
			log "  (docs/operations/trust-key-custody.md, \"Fingerprint reference\")."
			log "refusing the release build: its trust keys are not compared with the reference"
			exit 1
		fi
		log "################################################################################"
		log "UNVERIFIED: no out-of-band fingerprint reference (TRUST_FINGERPRINTS_REF is not set)."
		log "  The embedded trust keys below were NOT compared with the fingerprints recorded at the"
		log "  key ceremony. Pass TRUST_FINGERPRINTS_REF=<file> (docs/operations/trust-key-custody.md)."
		log "################################################################################"
		if [ -n "$klist" ]; then
			while read -r p id fp; do log "unverified: $p key \"$id\" fingerprint $fp"; done <<EOF
$klist
EOF
		fi
		exit 0
	fi
	if [ ! -f "$ref" ] || [ ! -r "$ref" ]; then
		log "FAIL: fingerprint reference $ref is missing or unreadable"
		log "refusing the release build: its trust keys are not compared with the reference"
		exit 1
	fi
	log "checking the embedded trust key fingerprints against $ref"
	# keys: the embedded list, one "purpose key-id fingerprint" per ";"-separated item.
	keys=$(printf '%s\n' "$klist" | tr '\n' ';')
	problems=$(awk -v keys="$keys" '
		BEGIN { n = split(keys, k, ";"); for (i = 1; i <= n; i++) if (k[i] != "") { split(k[i], f, " "); emb[f[1] " " f[2]] = f[3] } }
		FNR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
		{ sub(/\r$/, ""); sub(/#.*/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
		$0 == "" { next }
		{ lines++ }
		NF != 3 { print "reference line " FNR ": " NF " fields, want \"<purpose> <key-id> <fingerprint>\""; next }
		$1 != "update" && $1 != "license" { print "reference line " FNR ": purpose \"" $1 "\" for key-id \"" $2 "\", want update or license"; next }
		$2 !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ || length($2) > 64 { print "reference line " FNR ": bad key-id \"" $2 "\""; next }
		$3 !~ /^[0-9a-f]+$/ || length($3) != 64 { print "reference line " FNR ": " $1 " key \"" $2 "\": fingerprint is not 64 lowercase hex digits (" length($3) " characters)"; next }
		($1 " " $2) in ref { print "reference line " FNR ": " $1 " key \"" $2 "\" is listed twice (first on line " at[$1 " " $2] ")"; next }
		{ ref[$1 " " $2] = $3; at[$1 " " $2] = FNR }
		END {
			if (lines == 0) print "the reference holds no fingerprint line"
			for (x in emb) {
				split(x, f, " ")
				if (!(x in ref)) print f[1] " key \"" f[2] "\" is embedded but has no reference line (fingerprint " emb[x] ")"
				else if (ref[x] != emb[x]) print f[1] " key \"" f[2] "\": embedded fingerprint " emb[x] " differs from the reference " ref[x] " (line " at[x] ")"
			}
			for (x in ref) if (!(x in emb)) { split(x, f, " "); print f[1] " key \"" f[2] "\" is in the reference (line " at[x] ") but not embedded" }
		}' "$ref") || {
		log "FAIL: cannot read the fingerprint reference $ref"
		exit 1
	}
	if [ -n "$problems" ]; then
		while read -r line; do log "FAIL: $line"; done <<EOF
$problems
EOF
		log "  The keys this build embeds are not the ones in the reference. Do not release: compare"
		log "  deploy/trust/*.pub with the key ceremony record (docs/operations/trust-key-custody.md)."
		log "refusing the release build: its trust keys do not match the out-of-band fingerprints"
		exit 1
	fi
	while read -r p id fp; do log "ok: $p key \"$id\" fingerprint $fp matches the reference"; done <<EOF
$klist
EOF
	;;
*)
	usage
	;;
esac
