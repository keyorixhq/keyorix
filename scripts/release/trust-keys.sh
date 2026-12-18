#!/bin/sh
# trust-keys.sh -- the release trust anchors (#4889, ADR-062): read the committed update/license
# signing PUBLIC keys and refuse a release build that would embed none.
#
#   scripts/release/trust-keys.sh spec [--release] FILE
#   scripts/release/trust-keys.sh check UPDATE_SPEC UPDATE_SOURCE LICENSE_SPEC LICENSE_SOURCE
#
# spec   prints the keys of FILE (deploy/trust/update.pub or license.pub) as the comma-separated
#        "keyID=base64[@YYYY-MM-DD]" list pkg/trust expects, for the Makefile's TRUST_UPDATE_KEYS /
#        TRUST_LICENSE_KEYS. One key per line; "#" starts a comment; blank lines are skipped;
#        blanks around a line and a CRLF line end are removed. A missing or empty FILE prints
#        nothing (a dev build then trusts no key and every verify fails closed, as before).
#        Quiet: it runs on every make invocation, so it only warns on stderr, naming the line,
#        about a line it drops (see below). With --release (the image build for a v* tag) a
#        dropped line is an error instead: exit 1, nothing printed.
# check  the release gate (`make trust-keys-check`, a prerequisite of `make release`). Fails
#        unless BOTH specs are non-empty and every entry is a well-formed key: a key-id of
#        [A-Za-z0-9._-], "=", and the canonical standard base64 of a 32-byte Ed25519 public key,
#        not the all-zero key, not a small-order point (under the identity point, say, one fixed
#        signature verifies for every message) and not a non-canonical encoding (y >= p); the
#        same refusal as pkg/trust KeyRegistry.Add. An optional "@YYYY-MM-DD" after the key is its last valid day
#        (UTC; pkg/trust refuses the key from the next day on): it must be a calendar date and
#        not before today (UTC) when the check runs. A line of a key FILE must carry one (D1);
#        a key passed in a make variable may omit it. The two purposes must not share a key-id or
#        a public key (the update key must never be able to sign a license, nor the reverse).
#        SOURCE names where a spec came from (the file, or the make variable that overrode it)
#        for the messages. When SOURCE is a file, check reads it again and fails, naming the
#        line, if `spec` dropped a line of it: a key lost to a stray ";", a typographic quote or
#        a byte-order mark would otherwise leave a release with one key fewer and a green gate.
#
# Exit: 0 ok; 1 check failed (printed, with what to do); 2 usage error.
set -u
# One dialect: bracket ranges, tolower and the byte-wise BOM test mean ASCII bytes under any
# sh, awk (BWK/macOS, busybox, mawk, gawk) and grep. No `exit` inside a pipeline either: ksh93
# runs the last element of a pipeline in the current shell, so an exit there ends the script.
LC_ALL=C
export LC_ALL

log() { printf 'trust-keys: %s\n' "$*" >&2; }

usage() {
	log "usage: trust-keys.sh spec [--release] FILE | check UPDATE_SPEC UPDATE_SOURCE LICENSE_SPEC LICENSE_SOURCE"
	exit 2
}

# A character outside this set drops the whole line (see scan).
safe_chars='[A-Za-z0-9._+/=@-]'

# scan FILE: one output line per key file line that carries something after the comment, the
# surrounding blanks and a CR line end are removed: "K LINENO ENTRY" for a line spec passes on,
# "D LINENO" for one it drops because it has a character outside $safe_chars (a quote, "$", a
# backtick, ";", ",", a blank inside the line, a byte-order mark, any non-ASCII byte). The spec
# lands inside shell and make recipes (-ldflags "..."), so it must never carry shell syntax; the
# dropped text is never printed. A malformed but shell-safe line is kept for `check` to name.
scan() {
	awk '{ sub(/\r$/, ""); sub(/#.*/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
		$0 == "" { next }
		$0 !~ /^[A-Za-z0-9._+\/=@-]+$/ { print "D", FNR; next }
		{ print "K", FNR, $0 }' "$1"
}

# dropped_lines SCAN: the line numbers of the "D" lines of a scan output, one per line.
dropped_lines() {
	printf '%s\n' "$1" | awk '$1 == "D" { print $2 }'
}

# entries SPEC PURPOSE: one "PURPOSE KEYID PUB UNTIL" line per comma-separated entry. UNTIL is
# "-" for a key without a validity end, else "@" and the text after the "@". Malformed entries
# keep their raw text in KEYID so the check can name them; an empty field is "-".
entries() {
	printf '%s\n' "$1" | tr ',' '\n' | awk -v p="$2" '
		{ gsub(/[ \t\r]/, "") }
		$0 == "" { next }
		{
			i = index($0, "=")
			if (i == 0) { print p, $0, "-", "-"; next }
			id = substr($0, 1, i - 1); pub = substr($0, i + 1); until = "-"
			j = index(pub, "@")
			if (j > 0) { until = substr(pub, j); pub = substr(pub, 1, j - 1) }
			if (id == "") id = "-"
			if (pub == "") pub = "-"
			print p, id, pub, until
		}'
}

# point_problem B64: prints why the 32 bytes of B64 are not a usable Ed25519 public key, or
# nothing: a small-order point under any encoding (the seven y values of pkg/trust
# smallOrderKeys, compared with the sign bit cleared) or a y coordinate >= p = 2^255-19.
point_problem() {
	printf '%s\n' "$1" | awk '
		BEGIN {
			a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			small["0000000000000000000000000000000000000000000000000000000000000000"] = 1
			small["0100000000000000000000000000000000000000000000000000000000000000"] = 1
			small["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"] = 1
			small["c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"] = 1
			small["ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"] = 1
			small["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"] = 1
			small["eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"] = 1
		}
		{
			n = 0; acc = 0; nb = 0
			for (i = 1; i <= length($0); i++) {
				c = substr($0, i, 1)
				if (c == "=") break
				acc = acc * 64 + index(a, c) - 1; nb += 6
				if (nb >= 8) { nb -= 8; d = 2 ^ nb; b[n++] = int(acc / d); acc = acc % d }
			}
			if (n != 32) { print "is not 32 bytes"; exit }
			b[31] = b[31] % 128
			h = ""
			for (i = 0; i < 32; i++) h = h sprintf("%02x", b[i])
			if (h in small) { print "is a small-order point"; exit }
			if (b[0] >= 237 && b[31] == 127) {
				for (i = 1; i < 31; i++) if (b[i] != 255) exit
				print "is a non-canonical point encoding (y >= p)"
			}
		}'
}

# until_problem UNTIL TODAY: prints why UNTIL ("@YYYY-MM-DD") is not a usable validity end on
# TODAY (YYYY-MM-DD, UTC), or nothing. The date is the key's last valid day: today is fine.
until_problem() {
	printf '%s\n' "$1" | awk -v today="$2" '
		{ d = substr($0, 2) }
		d !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ { print "is not @YYYY-MM-DD"; exit }
		{
			y = substr(d, 1, 4) + 0; m = substr(d, 6, 2) + 0; dd = substr(d, 9, 2) + 0
			split("31 28 31 30 31 30 31 31 30 31 30 31", ml, " ")
			if (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ml[2] = 29
			if (m < 1 || m > 12 || dd < 1 || dd > ml[m]) { print "is not a calendar date"; exit }
			if (d < today) print "is in the past (today is " today " UTC): every binary would refuse the key"
		}'
}

# check_file SOURCE: when SOURCE is a key file (not a make variable), fail for every line of it
# that `spec` dropped, naming the line: the spec being checked then lacks that key. Fail too
# for a key line without "@YYYY-MM-DD": a release key has a validity end (decision D1,
# 2026-12-18). A key passed in a make variable (TRUST_*_KEYS=...) is not held to that; it
# does not come from the committed files a release is built from.
check_file() {
	[ -f "$1" ] || return 0
	scanned=$(scan "$1") || {
		log "FAIL: cannot read $1"
		return 1
	}
	file_rc=0
	dropped=$(dropped_lines "$scanned")
	if [ -n "$dropped" ]; then
		for n in $dropped; do
			log "FAIL: $1 line $n: characters outside $safe_chars, so spec dropped the line and its key would not be embedded"
		done
		log "  Fix the line (a stray \";\", a typographic quote, a byte-order mark, a blank inside the key): one \"<key-id>=<base64>@YYYY-MM-DD\" per line."
		file_rc=1
	fi
	undated=$(printf '%s\n' "$scanned" | awk '$1 == "K" && index($3, "@") == 0 { print $2 }')
	if [ -n "$undated" ]; then
		for n in $undated; do
			log "FAIL: $1 line $n: no validity end; a release key line ends in @YYYY-MM-DD, the key's last valid day (UTC)"
		done
		log "  Without it every binary built from the line trusts the key for ever. See docs/operations/trust-key-custody.md."
		file_rc=1
	fi
	return "$file_rc"
}

check_one() { # PURPOSE SPEC SOURCE
	purpose=$1 spec=$2 source=$3
	if [ -z "$(entries "$spec" "$purpose")" ]; then
		log "FAIL: no $purpose signing key: $source is missing or empty."
		log "  A release must embed the $purpose PUBLIC key, or \`keyorix\` refuses every $purpose artifact"
		log "  (\"no trusted keys configured for purpose\"). Commit the public half as one line"
		log "  \"<key-id>=<base64>@YYYY-MM-DD\" (the key from \`keyorix trust keygen --purpose $purpose\`, then"
		log "  its last valid day) to $source,"
		log "  or pass TRUST_$(printf '%s' "$purpose" | tr '[:lower:]' '[:upper:]')_KEYS=<key-id>=<base64> to make."
		log "  See docs/operations/trust-key-custody.md."
		return 1
	fi
	bad=0
	# shellcheck disable=SC2034 # p is the purpose column, unused here
	while read -r p id pub until; do
		if ! printf '%s' "$id" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'; then
			log "FAIL: $source: bad $purpose key-id \"$id\" (want [A-Za-z0-9._-], at most 64 chars, then =<base64>)"
			bad=1
		elif ! printf '%s' "$pub" | grep -Eq '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'; then
			log "FAIL: $source: $purpose key \"$id\" is not the base64 of a 32-byte Ed25519 public key"
			bad=1
		elif [ "$pub" = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]; then
			log "FAIL: $source: $purpose key \"$id\" is the all-zero placeholder, not a real key"
			bad=1
		elif problem=$(point_problem "$pub") && [ -n "$problem" ]; then
			log "FAIL: $source: $purpose key \"$id\" $problem, not a usable Ed25519 public key (generate one with \`keyorix trust keygen\`)"
			bad=1
		elif [ "$until" != "-" ] && problem=$(until_problem "$until" "$today") && [ -n "$problem" ]; then
			log "FAIL: $source: $purpose key \"$id\" validity end \"$until\" $problem (want @YYYY-MM-DD, the key's last valid day in UTC)"
			bad=1
		fi
	done <<EOF
$(entries "$spec" "$purpose")
EOF
	return "$bad"
}

case "${1:-}" in
spec)
	release=0
	if [ "${2:-}" = --release ]; then
		release=1
		shift
	fi
	[ $# -eq 2 ] || usage
	[ -f "$2" ] || exit 0
	scanned=$(scan "$2") || {
		log "FAIL: cannot read $2"
		exit 1
	}
	for n in $(dropped_lines "$scanned"); do
		if [ "$release" -eq 1 ]; then
			log "FAIL: $2 line $n: characters outside $safe_chars; the line would be dropped and its key not embedded"
		else
			log "WARNING: $2 line $n ignored: characters outside $safe_chars"
		fi
	done
	if [ "$release" -eq 1 ] && [ -n "$(dropped_lines "$scanned")" ]; then
		log "refusing the release build: fix the line(s) above (a stray \";\", a typographic quote, a byte-order mark, a blank inside the key)"
		exit 1
	fi
	printf '%s\n' "$scanned" | awk '$1 == "K" { printf "%s%s", sep, $3; sep = "," } END { if (sep != "") print "" }'
	;;
check)
	[ $# -eq 5 ] || usage
	today=$(date -u +%Y-%m-%d)
	log "checking the release trust keys (update: $3, license: $5, today $today UTC)"
	rc=0
	check_file "$3" || rc=1
	check_file "$5" || rc=1
	check_one update "$2" "$3" || rc=1
	check_one license "$4" "$5" || rc=1
	# What pkg/trust's registry refuses at start (a binary that cannot build its registry trusts
	# nothing): a duplicate key-id, one public key under two key-ids of a purpose, a key-id that
	# looks like another (ASCII case folded, "o" read as "0", "i" and "l" as "1": the folding of
	# pkg/trust keyIDSkeleton), and any key-id or public key shared by the two purposes.
	dups=$({
		entries "$2" update
		entries "$4" license
	} | awk '
		seen_id[$1 " " $2]++ == 1 { print "duplicate " $1 " key-id \"" $2 "\"" }
		$3 != "-" {
			k = $1 " " $3
			if (k in pub_id && pub_id[k] != $2) print "the same " $1 " public key is trusted as key-id \"" pub_id[k] "\" and as \"" $2 "\" (rotation adds a new key)"
			else pub_id[k] = $2
		}
		$2 != "-" {
			s = tolower($2); gsub(/o/, "0", s); gsub(/[il]/, "1", s)
			if (!(s in skel)) { skel[s] = $2; skel_p[s] = $1 }
			else if (skel[s] != $2) print $1 " key-id \"" $2 "\" looks like " skel_p[s] " key-id \"" skel[s] "\" (case, o/0, i/l/1)"
		}
		{ id_p[$2] = id_p[$2] " " $1; pub_p[$3] = pub_p[$3] " " $1 }
		END {
			for (k in id_p) if (id_p[k] ~ /update/ && id_p[k] ~ /license/) print "key-id \"" k "\" is used for both update and license (they need separate key-ids)"
			for (k in pub_p) if (k != "-" && pub_p[k] ~ /update/ && pub_p[k] ~ /license/) print "the same public key is trusted for both update and license (they need separate keys)"
		}')
	if [ -n "$dups" ]; then
		while read -r line; do log "FAIL: $line"; done <<EOF
$dups
EOF
		rc=1
	fi
	if [ "$rc" -ne 0 ]; then
		log "refusing the release build: it would ship without working trust anchors"
		exit 1
	fi
	for purpose in update license; do
		if [ "$purpose" = update ]; then spec=$2 source=$3; else spec=$4 source=$5; fi
		while read -r p id pub until; do
			if [ "$until" = "-" ]; then
				log "ok: $p key \"$id\" = $pub (from $source, no validity end)"
			else
				log "ok: $p key \"$id\" = $pub (from $source, valid through ${until#@} UTC)"
			fi
		done <<EOF
$(entries "$spec" "$purpose")
EOF
	done
	;;
*)
	usage
	;;
esac
