#!/usr/bin/env bash
# drive-vector.sh DIR VECTOR [fixed-clock]: plays testdata/vector.tsv through telemetry.sh
# (tm_start, tm_event, tm_result, tm_end) into DIR. With "fixed-clock" the time of each
# event is the one in the vector, as the Go test does; without it the real clock is used.
# Used by telemetry.bats under bash 3.2 and bash 5.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dir=$1 vector=$2 fixed=${3:-}
export RUN_TELEMETRY_DIR=$dir
# shellcheck source=../telemetry.sh
. "$here/../telemetry.sh"
tm_start "$dir" drive-vector.sh --vector "$vector" || exit 1
if [ "$fixed" = fixed-clock ]; then
	# shellcheck disable=SC2329 # replaces the library's clock
	_tm_now() { printf '%s' "$FAKE_TS"; }
fi
while IFS=$'\t' read -r -a f; do
	case ${f[0]} in
	event)
		FAKE_TS=${f[1]}
		tm_event "${f[3]}" "${f[2]}" "${f[4]}" ${f[5]+"${f[@]:5}"} || exit 1
		;;
	result)
		args=()
		args+=("kind=${f[1]}" "wall_s=${f[4]}")
		[ "${f[5]}" = - ] || args+=("execs=${f[5]}")
		[ "${f[6]}" = - ] || args+=("execs_per_sec=${f[6]}")
		[ "${f[7]}" = - ] || args+=("new_interesting=${f[7]}")
		tm_result "${f[2]}" "${f[3]}" "${args[@]}" || exit 1
		;;
	*) echo "bad vector line: ${f[0]}" >&2; exit 1 ;;
	esac
done <"$vector"
tm_end 0
