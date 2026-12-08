#!/usr/bin/env bash
# scripts/ci/ci-test-legs-date-test.sh -- calibration for date_epoch_utc and the
# two freshness checks in scripts/ci-test-legs.sh (#5113 part 3): they must give the
# same answer on GNU date (Linux, CI), which takes -d, and BSD date (macOS), which
# rejects -d ("date: illegal option") and takes -j -f. They run under:
#   native  whatever `date` this host has (a real GNU or BSD run, where that is);
#   gnu     a shim that behaves like GNU date (-d works, -j is refused);
#   bsd     a shim that behaves like BSD date (-d is refused with the macOS
#           message, -j -f works).
# The shims make both flavours testable on any host, so a Linux CI run also covers
# the macOS branch. They need python3 for the epoch arithmetic and are skipped
# (and logged) without it; the native run never needs it.
# Both directions per flavour: green on a known date, a fresh row and a leap day,
# red (rc 1, nothing printed, no "illegal option") on a malformed date, and the
# freshness checks flag a stale TEMPORARY row and a malformed one.
#
# Usage: scripts/ci/ci-test-legs-date-test.sh   (from anywhere)
#
# SC1090/SC1091: the sourced file is a variable path. SC2329: the row providers
# redefined per case are called by the sourced freshness checks, not here.
# shellcheck disable=SC1090,SC1091,SC2329
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
legs="$here/../ci-test-legs.sh"
real_date=$(command -v date)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); }
bad() {
	fail=$((fail + 1))
	printf 'FAIL: %s\n' "$1" >&2
}

# shim FLAVOUR: writes $work/FLAVOUR/date, a date that behaves like that
# flavour for the two forms ci-test-legs.sh uses and passes anything else (the
# plain `date -u +%Y-%m-%d`) to the host's real date.
shim() {
	local flavour=$1 d="$work/$1"
	mkdir -p "$d"
	cat >"$d/date" <<EOF
#!/usr/bin/env bash
real='$real_date'
epoch() { python3 -I -c 'import calendar,sys,time; print(calendar.timegm(time.strptime(sys.argv[1][:10], "%Y-%m-%d")))' "\$1" 2>/dev/null; }
flavour='$flavour'
case "\$*" in
*" -d "* | "-d "*)
	if [ "\$flavour" = bsd ]; then
		echo "date: illegal option -- d" >&2
		echo "usage: date [-jnRu] [-r seconds|file] [-v[+|-]val[ymwdHMS]] ..." >&2
		exit 1
	fi
	# GNU: date -u -d YMD +%s
	prev= target=
	for a in "\$@"; do
		[ "\$prev" = -d ] && target=\$a
		prev=\$a
	done
	# Real GNU date reads an empty -d as today 00:00 and exits 0.
	[ -n "\$target" ] || target=\$("\$real" -u +%Y-%m-%d)
	out=\$(epoch "\$target") || exit 1
	[ -n "\$out" ] || { echo "date: invalid date '\$target'" >&2; exit 1; }
	echo "\$out"
	;;
*" -j "* | "-j "*)
	if [ "\$flavour" = gnu ]; then
		echo "date: invalid option -- 'j'" >&2
		exit 1
	fi
	# BSD: date -u -j -f '%Y-%m-%d %H:%M:%S' 'YMD 00:00:00' +%s
	prev= target=
	for a in "\$@"; do
		[ "\$prev" = "%Y-%m-%d %H:%M:%S" ] && target=\$a
		prev=\$a
	done
	out=\$(epoch "\$target") || exit 1
	[ -n "\$out" ] || { echo "date: parsing failed" >&2; exit 1; }
	echo "\$out"
	;;
*)
	exec "\$real" "\$@"
	;;
esac
EOF
	chmod +x "$d/date"
}

# run_flavour NAME [SHIMDIR]: all cases with SHIMDIR (if any) first on PATH.
run_flavour() {
	local name=$1 shimdir=${2:-} rc today
	local before=$fail
	(
		[ -n "$shimdir" ] && PATH="$shimdir:$PATH"
		. "$legs"

		check() { # want_rc want_out desc cmd...
			local wrc=$1 wout=$2 desc=$3 got grc=0
			shift 3
			got=$("$@" 2>&1) || grc=$?
			if [ "$grc" -ne "$wrc" ] || [ "$got" != "$wout" ]; then
				echo "FAIL: [$name] $desc: want rc=$wrc out='$wout', got rc=$grc out='$got'"
				return 1
			fi
		}
		rc=0
		check 0 1796688000 "2026-12-08" date_epoch_utc 2026-12-08 || rc=1
		check 0 1835395200 "leap day 2028-02-29" date_epoch_utc 2028-02-29 || rc=1
		check 0 0 "epoch origin" date_epoch_utc 1970-01-01 || rc=1
		check 1 "" "garbage" date_epoch_utc garbage || rc=1
		check 1 "" "empty" date_epoch_utc "" || rc=1
		check 1 "" "month 13" date_epoch_utc 2026-13-45 || rc=1

		# The freshness checks, over rows this test supplies.
		today=$("$real_date" -u +%Y-%m-%d)
		coverage_floor_exclusions() { echo "pkg/a|TEMPORARY|reason|#1|$today"; }
		check 0 "" "coverage-floor: row added today is fresh" check_coverage_floor_exclusion_freshness || rc=1
		coverage_floor_exclusions() { echo "pkg/a|TEMPORARY|reason|#1|2000-01-01"; }
		got=$(check_coverage_floor_exclusion_freshness 2>&1) && {
			echo "FAIL: [$name] coverage-floor: a 2000-01-01 row passed"
			rc=1
		}
		case $got in *"STALE COVERAGE-FLOOR EXCLUSION"*) ;; *)
			echo "FAIL: [$name] coverage-floor: no STALE line: $got"
			rc=1
			;;
		esac
		coverage_floor_exclusions() { echo "pkg/a|TEMPORARY|reason|#1|not-a-date"; }
		got=$(check_coverage_floor_exclusion_freshness 2>&1) && {
			echo "FAIL: [$name] coverage-floor: a malformed date passed"
			rc=1
		}
		case $got in *"UNPARSEABLE DATE"*) ;; *)
			echo "FAIL: [$name] coverage-floor: no UNPARSEABLE line: $got"
			rc=1
			;;
		esac
		case $got in *"illegal option"*)
			echo "FAIL: [$name] coverage-floor: leaked 'illegal option': $got"
			rc=1
			;;
		esac
		coverage_floor_exclusions() { echo "pkg/a|PERMANENT|reason|#1|2000-01-01"; }
		check 0 "" "coverage-floor: PERMANENT rows are never stale" check_coverage_floor_exclusion_freshness || rc=1

		exclusion_entries() { echo "pkg/a|TEMPORARY|reason|#1|2000-01-01"; }
		got=$(check_exclusion_freshness 2>&1) && {
			echo "FAIL: [$name] exclusions: a 2000-01-01 row passed"
			rc=1
		}
		case $got in *"STALE EXCLUSION"*) ;; *)
			echo "FAIL: [$name] exclusions: no STALE line: $got"
			rc=1
			;;
		esac
		exclusion_entries() { echo "pkg/a|TEMPORARY|reason|#1|$today"; }
		check 0 "" "exclusions: row added today is fresh" check_exclusion_freshness || rc=1

		# Fail closed when today's date cannot be read: a stale row must not
		# pass, and nothing may be printed that reads as a pass. The `date`
		# function shadows the shim for the one plain today lookup only.
		date() {
			if [ "$*" = "-u +%Y-%m-%d" ]; then
				[ "$today_mode" = empty ] && return 0
				return 1
			fi
			command date "$@"
		}
		for today_mode in fail empty; do
			coverage_floor_exclusions() { echo "pkg/a|TEMPORARY|reason|#1|2000-01-01"; }
			got=$(check_coverage_floor_exclusion_freshness 2>&1) && {
				echo "FAIL: [$name] coverage-floor: today unreadable ($today_mode) but the check passed: $got"
				rc=1
			}
			case $got in *"CANNOT READ TODAY'S DATE"*) ;; *)
				echo "FAIL: [$name] coverage-floor: today unreadable ($today_mode), no CANNOT READ line: $got"
				rc=1
				;;
			esac
			exclusion_entries() { echo "pkg/a|TEMPORARY|reason|#1|2000-01-01"; }
			got=$(check_exclusion_freshness 2>&1) && {
				echo "FAIL: [$name] exclusions: today unreadable ($today_mode) but the check passed: $got"
				rc=1
			}
			case $got in *"CANNOT READ TODAY'S DATE"*) ;; *)
				echo "FAIL: [$name] exclusions: today unreadable ($today_mode), no CANNOT READ line: $got"
				rc=1
				;;
			esac
		done
		unset -f date
		exit "$rc"
	) >"$work/$name.out" 2>&1
	rc=$?
	if [ "$rc" -ne 0 ]; then
		bad "flavour $name"
		cat "$work/$name.out" >&2
	else
		ok
		echo "ci-test-legs-date-test: $name ok"
	fi
	[ "$fail" -eq "$before" ]
}

run_flavour native
if command -v python3 >/dev/null 2>&1; then
	shim gnu
	shim bsd
	run_flavour gnu-shim "$work/gnu"
	run_flavour bsd-shim "$work/bsd"
else
	echo "ci-test-legs-date-test: SKIP gnu-shim and bsd-shim (python3 not installed); native run only"
fi

echo "ci-test-legs-date-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
