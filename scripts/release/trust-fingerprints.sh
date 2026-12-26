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
#   scripts/release/trust-fingerprints.sh notes-ref [REF]
#   scripts/release/trust-fingerprints.sh check-binary BINARY [REF]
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
# notes-ref  the release-notes block (TRUST-FP-RELEASE-1) built from the REFERENCE file, not from
#        the keys: the lines `check` compares with, validated by the same rules (a bad reference is
#        an error and nothing is printed), never retyped. scripts/release/release-notes.sh calls
#        it. Needs no Go. REF as for check; one is required.
# check-binary  `check` for a built binary (the server image build, server/Dockerfile): the key
#        lists embedded in BINARY are read back with scripts/release/readbackkeys and compared with
#        REF by key-id and fingerprint. A stripped binary does not say which list is which purpose,
#        so the purpose column of REF is not compared here (check and binary-readback.sh keys cover
#        it). An embedded key with no REF line, a REF line with no embedded key and a differing
#        fingerprint fail, naming the key-id. Without any reference: as for check.
#
# Exit: 0 ok (or unverified and not required); 1 check failed (printed, with what to do);
# 2 usage error.
set -u
# One dialect, as trust-keys.sh: ASCII bytes under any sh and awk, no pipeline into a loop.
LC_ALL=C
export LC_ALL

log() { printf 'trust-fingerprints: %s\n' "$*" >&2; }

usage() {
	log "usage: trust-fingerprints.sh print | notes | check [REF] | notes-ref [REF] | check-binary BINARY [REF]"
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

# The reference parser, shared by check, check-binary and notes-ref: one rule set, so a line one of
# them refuses is refused by all. A valid line is kept in ref[] (by "purpose key-id"), at[] (its line
# number) and ord[] (file order); every refused line prints its problem.
# shellcheck disable=SC2016  # awk program text: the $0/$1 are awk's, not the shell's
ref_rules='
FNR == 1 && substr($0, 1, 3) == "\357\273\277" { $0 = substr($0, 4) }
{ sub(/\r$/, ""); sub(/#.*/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
$0 == "" { next }
{ lines++ }
NF != 3 { print "reference line " FNR ": " NF " fields, want \"<purpose> <key-id> <fingerprint>\""; next }
$1 != "update" && $1 != "license" { print "reference line " FNR ": purpose \"" $1 "\" for key-id \"" $2 "\", want update or license"; next }
$2 !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ || length($2) > 64 { print "reference line " FNR ": bad key-id \"" $2 "\""; next }
$3 !~ /^[0-9a-f]+$/ || length($3) != 64 { print "reference line " FNR ": " $1 " key \"" $2 "\": fingerprint is not 64 lowercase hex digits (" length($3) " characters)"; next }
($1 " " $2) in ref { print "reference line " FNR ": " $1 " key \"" $2 "\" is listed twice (first on line " at[$1 " " $2] ")"; next }
{ ref[$1 " " $2] = $3; at[$1 " " $2] = FNR; ord[++no] = $1 " " $2 " " $3 }
'

# no_reference KIND: the answer when there is no reference at all (see the header), for the keys in
# $klist; KIND is "key" (check: "<purpose> <key-id> <fp>" lines) or "binary" ("<key-id> <fp>").
no_reference() {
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
		if [ "$1" = binary ]; then
			while read -r id fp; do log "unverified: key \"$id\" fingerprint $fp"; done <<EOF
$klist
EOF
		else
			while read -r p id fp; do log "unverified: $p key \"$id\" fingerprint $fp"; done <<EOF
$klist
EOF
		fi
	fi
	exit 0
}

# need_reference REF: exit 1 unless REF is a readable file.
need_reference() {
	if [ ! -f "$1" ] || [ ! -r "$1" ]; then
		log "FAIL: fingerprint reference $1 is missing or unreadable"
		log "refusing the release build: its trust keys are not compared with the reference"
		exit 1
	fi
}

# ref_problems: the problems of the reference $ref alone (no key list), one per line.
ref_problems() {
	awk "$ref_rules"'
		END { if (lines == 0) print "the reference holds no fingerprint line" }' "$ref"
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
notes-ref)
	[ $# -le 2 ] || usage
	ref=${2:-${TRUST_FINGERPRINTS_REF:-}}
	[ -n "$ref" ] || usage
	need_reference "$ref"
	problems=$(ref_problems) || {
		log "FAIL: cannot read the fingerprint reference $ref"
		exit 1
	}
	if [ -n "$problems" ]; then
		while read -r line; do log "FAIL: $line"; done <<EOF
$problems
EOF
		log "refusing to publish a fingerprint block from a malformed reference ($ref)"
		exit 1
	fi
	klist=$(awk "$ref_rules"'END { for (i = 1; i <= no; i++) print ord[i] }' "$ref") || {
		log "FAIL: cannot read the fingerprint reference $ref"
		exit 1
	}
	printf '%s\n' "### Release trust keys" "" \
		"Fingerprints of the update bundle and license signing public keys, as recorded at the key ceremony." \
		"The release build is refused unless the keys it embeds have exactly these fingerprints." \
		"Fingerprint: SHA-256 of the raw 32-byte Ed25519 public key. Compare with \`keyorix trust list\` on the installed binary." \
		"" '```' "# purpose key-id fingerprint" "$klist" '```'
	;;
check)
	[ $# -le 2 ] || usage
	ref=${2:-${TRUST_FINGERPRINTS_REF:-}}
	fingerprints
	[ -n "$ref" ] || no_reference key
	need_reference "$ref"
	log "checking the embedded trust key fingerprints against $ref"
	# keys: the embedded list, one "purpose key-id fingerprint" per ";"-separated item.
	keys=$(printf '%s\n' "$klist" | tr '\n' ';')
	problems=$(awk -v keys="$keys" '
		BEGIN { n = split(keys, k, ";"); for (i = 1; i <= n; i++) if (k[i] != "") { split(k[i], f, " "); emb[f[1] " " f[2]] = f[3] } }
		'"$ref_rules"'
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
check-binary)
	[ $# -ge 2 ] && [ $# -le 3 ] || usage
	bin=$2
	ref=${3:-${TRUST_FINGERPRINTS_REF:-}}
	if [ ! -f "$bin" ]; then
		log "FAIL: no such binary: $bin"
		exit 1
	fi
	abs=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin") || exit 1
	lists=$(go -C "$root" run ./scripts/release/readbackkeys "$abs") || {
		log "FAIL: cannot read the embedded key lists of $bin (scripts/release/readbackkeys, above)"
		exit 1
	}
	# Every embedded list is parsed by trustfp, the one fingerprint implementation, as "update": the
	# purpose only labels the output and is dropped below.
	set --
	while read -r l; do
		[ -z "$l" ] || set -- "$@" update "$l"
	done <<EOF
$lists
EOF
	klist=
	if [ $# -gt 0 ]; then
		klist=$(go -C "$root" run ./scripts/release/trustfp "$@" | awk '{ print $2, $3 }') || {
			log "FAIL: cannot compute the key fingerprints of $bin (scripts/release/trustfp, above)"
			exit 1
		}
	fi
	[ -n "$ref" ] || no_reference binary
	need_reference "$ref"
	log "checking the trust key fingerprints embedded in $bin against $ref"
	keys=$(printf '%s\n' "$klist" | tr '\n' ';')
	problems=$(awk -v keys="$keys" '
		BEGIN { n = split(keys, k, ";"); for (i = 1; i <= n; i++) if (k[i] != "") { split(k[i], f, " "); emb[f[1]] = f[2] } }
		'"$ref_rules"'
		END {
			if (lines == 0) print "the reference holds no fingerprint line"
			for (x in ref) { split(x, f, " "); byid[f[2]] = byid[f[2]] " " ref[x]; lineof[f[2]] = at[x] }
			for (id in emb) {
				if (!(id in byid)) print "key \"" id "\" is embedded but has no reference line (fingerprint " emb[id] ")"
				else if (index(byid[id] " ", " " emb[id] " ") == 0) print "key \"" id "\": embedded fingerprint " emb[id] " differs from the reference" byid[id] " (line " lineof[id] ")"
			}
			for (id in byid) if (!(id in emb)) print "key \"" id "\" is in the reference (line " lineof[id] ") but not embedded"
		}' "$ref") || {
		log "FAIL: cannot read the fingerprint reference $ref"
		exit 1
	}
	if [ -n "$problems" ]; then
		while read -r line; do log "FAIL: $line"; done <<EOF
$problems
EOF
		log "  The keys this binary embeds are not the ones in the reference. Do not publish it: compare"
		log "  deploy/trust/*.pub with the key ceremony record (docs/operations/trust-key-custody.md)."
		log "refusing the build: the trust keys embedded in $bin do not match the out-of-band fingerprints"
		exit 1
	fi
	while read -r id fp; do log "ok: key \"$id\" fingerprint $fp is in the reference"; done <<EOF
$klist
EOF
	;;
*)
	usage
	;;
esac
