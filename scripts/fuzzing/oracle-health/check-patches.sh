#!/usr/bin/env bash
# check-patches.sh: report oracle-health entries whose planted-defect patch no longer applies.
#
# oracle-health.sh replays every entry, which takes hours. A patch goes stale much sooner:
# any change to the lines it touches is enough, and a stale entry stops watching its
# fuzzer without anyone noticing. This is the cheap daily check: `git apply --check` per
# entry against the current tree, seconds in total.
#
# Usage: check-patches.sh [--entries DIR]
# Exit:  0 every patch applies, 1 at least one patch is missing or stale, 2 usage.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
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

conf_value() { # file key
	sed -n "s/^$2=//p" "$1" | head -1
}

total=0 stale=0
for conf in "$entries"/*.conf; do
	[ -e "$conf" ] || continue
	id=$(basename "$conf" .conf)
	kind=$(conf_value "$conf" KIND)
	case "${kind:-plant}" in plant) ;; *) continue ;; esac
	total=$((total + 1))
	patch="$entries/$(conf_value "$conf" PATCH)"
	[ "$patch" = "$entries/" ] && patch="$entries/$id.patch"
	if [ ! -f "$patch" ]; then
		echo "STALE  $id: patch file $(basename "$patch") is missing"
		stale=$((stale + 1))
	elif ! err=$(cd "$root" && git apply --check --whitespace=nowarn "$patch" 2>&1); then
		echo "STALE  $id: $(printf '%s' "$err" | head -1 | cut -c1-120)"
		stale=$((stale + 1))
	fi
done
echo "check-patches: $total plant entries, $stale stale"
[ "$stale" -eq 0 ]
