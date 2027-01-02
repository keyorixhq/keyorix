#!/usr/bin/env bash
# check-patches.sh: report oracle-health entries whose planted-defect patch no longer applies.
#
# oracle-health.sh replays every entry, which takes hours. A patch goes stale much sooner:
# any change to the lines it touches is enough, and a stale entry stops watching its
# fuzzer without anyone noticing. This is the cheap daily check: `git apply --check` per
# entry against the current tree, seconds in total.
#
# Entries are read with the runner's own oh_parse_conf (lib.sh), so a conf the runner
# would refuse (CONF-ERROR) is reported here as stale instead of being skipped, and a
# repeated key resolves the same way (last wins). selftest entries have no patch.
#
# A stale patch also prints the file, the first conflicting hunk, the first line the plant
# changes, whether that line is still in the file (context drifted: regenerate) or gone
# (code changed shape: re-model or remove the plant), the fuzz target that owns it and
# the commit that last touched the file (the PR that broke the plant).
#
# Usage: check-patches.sh [--entries DIR]
# Exit:  0 every patch applies, 1 at least one patch is missing, stale or has a bad
#        conf, 2 usage or no plant entries at all.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib.sh
. "$here/lib.sh"
entries="$here/entries.d"
while [ $# -gt 0 ]; do
	case $1 in
	--entries) entries=$2; shift ;;
	*) echo "check-patches: unknown argument $1" >&2; exit 2 ;;
	esac
	shift
done
[ -d "$entries" ] || { echo "check-patches: no registry directory $entries" >&2; exit 2; }
root=$(git -C "$here" rev-parse --show-toplevel) || exit 2

# explain_stale <patch> <git apply error line>: for a "patch failed: FILE:LINE" error, print
# the file, the first conflicting hunk (the one starting at LINE, else the file's first),
# the first line the plant changes, and whether that line is still in the file (context
# drift: regenerate) or gone (code rewritten: re-model or remove the plant). Prints nothing
# for any other error.
explain_stale() {
	local patch=$1 err=$2 loc file line hunk changed expect text hit at drift last
	case $err in *"patch failed: "*) ;; *) return 0 ;; esac
	loc=${err#*patch failed: }
	file=${loc%:*}
	line=${loc##*:}
	hunk=$(awk -v f="$file" -v l="$line" '
		function flush() { if (h != "") { n++; H[n] = h; C[n] = c; S[n] = s; K[n] = k } h = ""; c = ""; k = 0 }
		/^\+\+\+ b\// { flush(); cur = substr($0, 7); next }
		/^@@ / { flush(); if (cur == f) { h = $0; split($2, a, ","); s = substr(a[1], 2) + 0 } next }
		h != "" && c == "" && /^ / { k++ }
		h != "" && c == "" && /^[-+]/ { c = $0 }
		END {
			flush()
			for (i = 1; i <= n; i++) if (S[i] == l + 0) { print H[i] "\n" C[i] "\n" S[i] + K[i]; exit }
			if (n > 0) print H[1] "\n" C[1] "\n" S[1] + K[1]
		}' "$patch")
	[ -n "$hunk" ] || return 0
	changed=$(printf '%s\n' "$hunk" | sed -n 2p)
	expect=$(printf '%s\n' "$hunk" | sed -n 3p)
	echo "       file:   $file"
	echo "       hunk:   $(printf '%s\n' "$hunk" | sed -n 1p | cut -c1-120)"
	echo "       plant:  $(printf '%s' "$changed" | cut -c1-120)"
	case $changed in
	-*)
		text=${changed#-}
		if hit=$(grep -nFx -m1 -- "$text" "$root/$file" 2>/dev/null); then
			at=${hit%%:*}
			drift=$((at - expect))
			echo "       now:    that line is still in the file at line $at: context drifted, regenerate the patch (patch expects line $expect, drift $(printf '%+d' "$drift"))"
		else
			echo "       now:    that line is gone from the file: the code changed shape, re-model or remove the plant"
		fi
		;;
	esac
	echo "       target: ${OH_TARGET:-$OH_RUN} in ${OH_PKG:-?}"
	# The commit that last changed the file is the usual culprit when this runs on every
	# head, so name it (its subject, and the PR number when the subject carries one).
	last=$(git -C "$root" log -1 --format='%h %s' -- "$file" 2>/dev/null | cut -c1-120)
	[ -z "$last" ] || echo "       last touched by: $last"
}

msgdir=$(mktemp -d) || exit 2
trap 'rm -rf "$msgdir"' EXIT
msg="$msgdir/parse.msg"

total=0 stale=0
for conf in "$entries"/*.conf; do
	[ -e "$conf" ] || continue
	id=$(basename "$conf" .conf)
	if ! oh_parse_conf "$conf" >"$msg" 2>&1; then
		first=$(head -1 "$msg")
		first=${first#"$conf":}
		echo "STALE  $id: bad conf: $(printf '%s' "${first# }" | cut -c1-120)"
		total=$((total + 1))
		stale=$((stale + 1))
		continue
	fi
	[ "$OH_KIND" = plant ] || continue
	total=$((total + 1))
	patch="$entries/${OH_PATCH:-$id.patch}"
	if [ ! -f "$patch" ]; then
		echo "STALE  $id: patch file $(basename "$patch") is missing"
		stale=$((stale + 1))
	elif ! err=$(cd "$root" && git apply --check --whitespace=nowarn "$patch" 2>&1); then
		first=$(printf '%s' "$err" | head -1)
		echo "STALE  $id: $(printf '%s' "$first" | cut -c1-120)"
		explain_stale "$patch" "$first"
		stale=$((stale + 1))
	fi
done
[ "$total" -gt 0 ] || { echo "check-patches: no plant entries in $entries" >&2; exit 2; }
echo "check-patches: $total plant entries, $stale stale"
if [ "$stale" -gt 0 ]; then
	echo "check-patches: regenerate a stale plant by hand: redo its edit in the file, 'git diff FILE > entries.d/ID.patch', 'git checkout -- FILE' (scripts/fuzzing/README.md, \"Regenerating a stale plant\")"
	exit 1
fi
