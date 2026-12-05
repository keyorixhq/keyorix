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
		echo "STALE  $id: $(printf '%s' "$err" | head -1 | cut -c1-120)"
		stale=$((stale + 1))
	fi
done
[ "$total" -gt 0 ] || { echo "check-patches: no plant entries in $entries" >&2; exit 2; }
echo "check-patches: $total plant entries, $stale stale"
[ "$stale" -eq 0 ]
