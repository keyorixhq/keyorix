#!/usr/bin/env bash
# guard-expiry-report.sh -- the only place a guard's expiry dates meet the
# calendar (docs/guard-rollout-contract.md rule 1). Runs on the nightly
# schedule on main, never on a PR or in the merge queue.
#
# It evaluates every dated exemption against today:
#   - Go: every Test*NotExpired test in every package that calls
#     guardrules.CheckExpiry, with KEYORIX_GUARD_EXPIRY_TODAY set
#     (full-row-write and child-parent-liveness pending rows,
#     knownOpenTolerances, NamedLockPendingExpires, ADR open decisions);
#   - shell: TEMPORARY rows of scripts/ci-test-legs.sh's exclusion tables,
#     which expire 30 days after their "added" date.
# A row is "due" when it expires within 7 days (it is valid through the end
# of its day), "expired" after that.
#
# Usage: scripts/guard-expiry-report.sh [--today YYYY-MM-DD] [--out FILE]
#   --out writes the Markdown report (for the nightly issue) to FILE;
#   progress goes to stderr either way.
# Exit: 0 nothing due, 1 something due (warn), 2 something expired,
#       3 the check itself failed (a test failed for a reason an expired row does
#       not explain; this wins over 1 and 2 and the report lists the failure
#       first), or invalid input.
set -euo pipefail

# Only the verdict lines at the bottom may exit 1 or 2. Any other abort under
# set -e (a missing file, an unwritable --out, a crashed tool) would otherwise
# read as "something is due" or "expired" to the caller, so it becomes exit 3.
verdict=0 work="" out=""
# shellcheck disable=SC2329 # invoked by the EXIT trap
finish() {
	local rc=$?
	[ -z "$work" ] || rm -rf "$work"
	if [ "$verdict" -eq 0 ] && [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
		echo "guard-expiry-report: internal failure (exit $rc before a verdict); reporting it as a failed check, not a due or expired row" >&2
		rc=3
	fi
	# Invalid input exits before the report is written; leave a one-line reason so
	# the nightly issue does not read "no report" with the cause only in the job log.
	if [ "$verdict" -eq 0 ] && [ "$rc" -eq 3 ] && [ -n "$out" ] && [ ! -s "$out" ]; then
		echo "guard-expiry-report: the check itself failed before a report was written (exit 3); see the job log for the reason" >"$out" 2>/dev/null || true
	fi
	exit "$rc"
}
trap finish EXIT

today="" out=""
while [ $# -gt 0 ]; do
	case "$1" in
	--today) today="$2"; shift 2 ;;
	--out) out="$2"; shift 2 ;;
	*) echo "usage: $0 [--today YYYY-MM-DD] [--out FILE]" >&2; exit 3 ;;
	esac
done
[ -n "$today" ] || today=$(date -u +%Y-%m-%d)
[[ "$today" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "guard-expiry-report: --today must be YYYY-MM-DD, got '$today'" >&2; exit 3; }

command -v python3 >/dev/null 2>&1 || { echo "guard-expiry-report: python3 not found (needed to read dates)" >&2; exit 3; }
python3 -I -c 'import datetime, sys; datetime.date(*map(int, sys.argv[1].split("-")))' "$today" 2>/dev/null ||
	{ echo "guard-expiry-report: --today '$today' is not a real calendar date" >&2; exit 3; }

work=$(mktemp -d)
tsv="$work/rows.tsv"
: >"$tsv"

pkgs=()
while IFS= read -r f; do
	d=$(dirname "$f")
	case " ${pkgs[*]:-} " in *" ./$d "*) ;; *) pkgs+=("./$d") ;; esac
done < <(grep -rlE 'guardrules\.CheckExpiry\(' --include='*_test.go' --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=.scratch . | sed 's#^\./##' | sort)
[ "${#pkgs[@]}" -gt 0 ] || { echo "guard-expiry-report: found no package calling guardrules.CheckExpiry; the search is broken" >&2; exit 3; }

echo "guard-expiry-report: today=$today; running Test*NotExpired in ${#pkgs[@]} package(s): ${pkgs[*]}" >&2
go_rc=0
# -trimpath (a machine-wide GOFLAGS) breaks source-locating tests; unset is legal under set -u (#5326).
goflags=${GOFLAGS:-}
KEYORIX_GUARD_EXPIRY_TODAY="$today" KEYORIX_GUARD_EXPIRY_REPORT="$tsv" GOFLAGS="${goflags//-trimpath/}" \
	go test -count=1 -run 'NotExpired$' "${pkgs[@]}" >"$work/go.log" 2>&1 || go_rc=$?
ran=$(grep -cE '^(ok|FAIL|---)' "$work/go.log" || true)
echo "guard-expiry-report: go test exit $go_rc ($ran result lines)" >&2

# CheckExpiry fails its own test (t.Errorf) on an expired row, so a failing go
# test is normal when a row expired. The check itself failed only when the log
# shows something an expired row does not explain: a panic, a build or setup
# failure, a crashed test binary (go prints "exit status N" for os.Exit and
# "signal: killed" for an OOM kill, with no "--- FAIL" line; an ordinary t.Errorf
# failure prints neither), an error line other than the expiry's own, no failing
# test at all, or a failing test without an expired row (a subtest's row also
# explains its parent).
check_failed=0
if [ "$go_rc" -ne 0 ]; then
	awk -F'\t' '$1 == "expired" { print $7 }' "$tsv" >"$work/expired.names"
	grep -E '^[[:space:]]*--- FAIL: ' "$work/go.log" | sed -E 's/^[[:space:]]*--- FAIL: ([^ ]+).*/\1/' >"$work/failed.names" || true
	grep -E '^[[:space:]]+[^[:space:]]+\.go:[0-9]+:' "$work/go.log" | grep -vE ' expired on |WARNING:' >"$work/other-errors.txt" || true
	if grep -qE '^panic:|\[(build|setup) failed\]|^exit status [0-9]+$|^signal: ' "$work/go.log" || [ -s "$work/other-errors.txt" ] || [ ! -s "$work/failed.names" ]; then
		check_failed=1
	fi
	while IFS= read -r name; do
		explained=0
		while IFS= read -r exp; do
			case "$exp" in "$name" | "$name"/*) explained=1 ;; esac
		done <"$work/expired.names"
		[ "$explained" -eq 1 ] || check_failed=1
	done <"$work/failed.names"
	if [ "$check_failed" -eq 1 ]; then
		grep -E -- '--- FAIL|^FAIL|panic:|cannot|undefined|\.go:[0-9]+:' "$work/go.log" | head -20 >"$work/failure.txt" || true
		[ -s "$work/failure.txt" ] || tail -n 20 "$work/go.log" >"$work/failure.txt"
		echo "guard-expiry-report: check failed: go test exit $go_rc is not explained by an expired row (it wins over any due or expired row; see the report)" >&2
	fi
fi

echo "guard-expiry-report: checking TEMPORARY rows in scripts/ci-test-legs.sh (30-day budget)" >&2
# shellcheck source=scripts/ci-test-legs.sh
source scripts/ci-test-legs.sh
# A row whose added date is not a real YYYY-MM-DD day is invalid input (exit 3,
# one line per row naming the value), never a crash that reads as "due".
rows_rc=0
{ exclusion_entries | sed 's/^/exclusion_entries|/'; coverage_floor_exclusions | sed 's/^/coverage_floor_exclusions|/'; } |
	python3 -I -c '
import sys, re, datetime
today = datetime.date.fromisoformat(sys.argv[1])
bad = 0
for line in sys.stdin:
    src, pattern, kind, reason, issue, added = (line.rstrip("\n").split("|") + [""] * 6)[:6]
    if kind != "TEMPORARY":
        continue
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", added):
            raise ValueError(added)
        exp = datetime.date(*map(int, added.split("-"))) + datetime.timedelta(days=30)
    except ValueError:
        print("guard-expiry-report: scripts/ci-test-legs.sh " + src + " row " + repr(pattern) + ": added date " + repr(added) + " is not a real YYYY-MM-DD day", file=sys.stderr)
        bad = 1
        continue
    days = (exp - today).days
    state = "expired" if days < 0 else "due" if days <= 7 else ""
    if state:
        print("\t".join([state, str(days), exp.isoformat(), "scripts/ci-test-legs.sh " + src, pattern, (reason + " " + issue).strip(), "exclusion-freshness"]))
sys.exit(3 if bad else 0)
' "$today" >>"$tsv" || rows_rc=$?
case "$rows_rc" in
0) ;;
3) exit 3 ;;
*) echo "guard-expiry-report: reading the TEMPORARY rows failed (exit $rows_rc)" >&2; exit 3 ;;
esac

due=$(grep -c '^due' "$tsv" || true)
expired=$(grep -c '^expired' "$tsv" || true)
report() {
	echo "Guard expiry check for **$today** (warns 7 days ahead; see docs/guard-rollout-contract.md)."
	echo
	if [ "$check_failed" -eq 1 ]; then
		echo "**The check itself failed** (go test exit $go_rc, not explained by an expired row); this verdict wins over the rows below:"
		echo '```'
		cat "$work/failure.txt"
		echo '```'
		echo
	fi
	if [ "$((due + expired))" -gt 0 ]; then
		echo "| state | days left | expires | where | what | note |"
		echo "|---|---|---|---|---|---|"
		sort -t$'\t' -k2,2n "$tsv" | awk -F'\t' '{ printf "| %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6 }'
		echo
		echo "Resolve each row (delete it once its fix merged) or renew it with a stated reason. PR checks never read these dates, so nothing is blocked; this issue is the only signal."
	elif [ "$check_failed" -eq 1 ]; then
		echo "No due or expired row was reported, but the check failed, so the list may be incomplete."
	else
		echo "No dated exemption expires within 7 days."
	fi
}
if [ -n "$out" ]; then report >"$out"; else report; fi
echo "guard-expiry-report: $due due, $expired expired" >&2

verdict=1
[ "$check_failed" -eq 0 ] || exit 3
[ "$expired" -eq 0 ] || exit 2
[ "$due" -eq 0 ] || exit 1
exit 0
