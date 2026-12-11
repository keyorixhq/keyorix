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
#        scripts/guard-expiry-report.sh --self-test
#   --out writes the Markdown report (for the nightly issue) to FILE;
#   progress goes to stderr either way.
#   --self-test drives the script on a throwaway repo with a fake go.
# Exit: 0 nothing due, 1 something due (warn), 2 something expired,
#       3 the check itself failed (go test failed) and no row is expired,
#       4 the check itself failed AND a row is expired. A failed tool run is
#         never read as a verdict: the rows may be incomplete, so 4 is never 2,
#         and the report and stderr always carry the go test failure lines.
set -euo pipefail

# --self-test: GUARD_EXPIRY_REPORT_UNDER_TEST points the same cases at another copy
# of the script (the red proof runs them against the pre-fix script).
self_test() {
	local d fails=0 self target
	self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
	target=${GUARD_EXPIRY_REPORT_UNDER_TEST:-$self}
	d=$(mktemp -d "${TMPDIR:-/tmp}/ger-test.XXXXXX")
	trap 'rm -rf "$d"' RETURN
	mkdir -p "$d/bin" "$d/repo/pkg" "$d/repo/scripts"
	printf 'package pkg\n\nvar _ = guardrules.CheckExpiry(nil)\n' >"$d/repo/pkg/x_test.go"
	cat >"$d/repo/scripts/ci-test-legs.sh" <<'EOF'
exclusion_entries() { if [ -n "${GER_EXPIRED_ROW:-}" ]; then echo "pat|TEMPORARY|why|#1|2020-01-01"; fi; }
coverage_floor_exclusions() { :; }
EOF
	cat >"$d/bin/go" <<'EOF'
#!/bin/sh
printf 'GOFLAGS=[%s]\n' "${GOFLAGS-unset}" >"$GER_GO_LOG"
if [ "${GER_GO_FAIL:-}" = 1 ]; then
	echo '--- FAIL: TestBoomNotExpired (0.00s)'
	echo 'FAIL	example.test/pkg	0.01s'
	exit 1
fi
exit 0
EOF
	chmod +x "$d/bin/go"
	check() { # check <name> <want-rc> <file: report|err|golog> <want-regex> <env args...>
		local name=$1 want=$2 file=$3 pat=$4 rc=0 f
		shift 4
		rm -f "$d/golog" "$d/report" "$d/err"
		(cd "$d/repo" && env "$@" GER_GO_LOG="$d/golog" PATH="$d/bin:$PATH" TMPDIR="$d" \
			"$BASH" "$target" --today 2026-06-01 --out "$d/report" >"$d/out" 2>"$d/err") || rc=$?
		f="$d/$file"
		if [ "$rc" -eq "$want" ] && grep -Eq -- "$pat" "$f" 2>/dev/null; then
			echo "ok   $name"
		else
			echo "FAIL $name: rc=$rc (want $want) $file=[$(tail -n 3 "$f" 2>/dev/null)] err=[$(tail -n 3 "$d/err" 2>/dev/null)]"
			fails=$((fails + 1))
		fi
	}
	check "clean: exit 0" 0 report 'No dated exemption expires' GER_X=1
	check "expired row, go test ok: exit 2" 2 report '\| expired \|' GER_EXPIRED_ROW=1
	check "go test fails, no expired row: exit 3, failure in the report" 3 report 'FAIL: TestBoomNotExpired' GER_GO_FAIL=1
	# class of #5326: a tool failure must not be read as a verdict
	check "go test fails AND a row is expired: distinct exit 4, failure in the report" 4 report 'FAIL: TestBoomNotExpired' GER_GO_FAIL=1 GER_EXPIRED_ROW=1
	check "go test fails AND a row is expired: failure on stderr too" 4 err 'FAIL: TestBoomNotExpired' GER_GO_FAIL=1 GER_EXPIRED_ROW=1
	check "go test fails AND a row is expired: the expired row is still reported" 4 report '\| expired \|' GER_GO_FAIL=1 GER_EXPIRED_ROW=1
	# GOFLAGS: an unset one must not abort under set -u; -trimpath is stripped like in guard-meets-open-prs.sh
	check "GOFLAGS unset: no unbound variable, go test runs with it empty" 0 golog '^GOFLAGS=\[\]$' -u GOFLAGS
	check "GOFLAGS set: -trimpath is stripped, the rest is kept" 0 golog '^GOFLAGS=\[ -mod=mod\]$' 'GOFLAGS=-trimpath -mod=mod'
	[ "$fails" -eq 0 ]
}

today="" out=""
while [ $# -gt 0 ]; do
	case "$1" in
	--today) today="$2"; shift 2 ;;
	--out) out="$2"; shift 2 ;;
	--self-test) self_test; exit $? ;;
	*) echo "usage: $0 [--today YYYY-MM-DD] [--out FILE] | --self-test" >&2; exit 3 ;;
	esac
done
[ -n "$today" ] || today=$(date -u +%Y-%m-%d)
[[ "$today" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "guard-expiry-report: --today must be YYYY-MM-DD, got '$today'" >&2; exit 3; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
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
goflags=${GOFLAGS:-} # unset is legal under set -u; -trimpath breaks source-locating tests
KEYORIX_GUARD_EXPIRY_TODAY="$today" KEYORIX_GUARD_EXPIRY_REPORT="$tsv" GOFLAGS="${goflags//-trimpath/}" \
	go test -count=1 -run 'NotExpired$' "${pkgs[@]}" >"$work/go.log" 2>&1 || go_rc=$?
ran=$(grep -cE '^(ok|FAIL|---)' "$work/go.log" || true)
echo "guard-expiry-report: go test exit $go_rc ($ran result lines)" >&2

echo "guard-expiry-report: checking TEMPORARY rows in scripts/ci-test-legs.sh (30-day budget)" >&2
# shellcheck source=scripts/ci-test-legs.sh
source scripts/ci-test-legs.sh
{ exclusion_entries | sed 's/^/exclusion_entries|/'; coverage_floor_exclusions | sed 's/^/coverage_floor_exclusions|/'; } |
	python3 -c '
import sys, datetime
today = datetime.date.fromisoformat(sys.argv[1])
for line in sys.stdin:
    src, pattern, kind, reason, issue, added = (line.rstrip("\n").split("|") + [""] * 6)[:6]
    if kind != "TEMPORARY":
        continue
    exp = datetime.date.fromisoformat(added) + datetime.timedelta(days=30)
    days = (exp - today).days
    state = "expired" if days < 0 else "due" if days <= 7 else ""
    if state:
        print("\t".join([state, str(days), exp.isoformat(), "scripts/ci-test-legs.sh " + src, pattern, (reason + " " + issue).strip(), "exclusion-freshness"]))
' "$today" >>"$tsv"

due=$(grep -c '^due' "$tsv" || true)
expired=$(grep -c '^expired' "$tsv" || true)
report() {
	echo "Guard expiry check for **$today** (warns 7 days ahead; see docs/guard-rollout-contract.md)."
	echo
	if [ "$((due + expired))" -gt 0 ]; then
		echo "| state | days left | expires | where | what | note |"
		echo "|---|---|---|---|---|---|"
		sort -t$'\t' -k2,2n "$tsv" | awk -F'\t' '{ printf "| %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6 }'
		echo
		echo "Resolve each row (delete it once its fix merged) or renew it with a stated reason. PR checks never read these dates, so nothing is blocked; this issue is the only signal."
	else
		echo "No dated exemption expires within 7 days."
	fi
	if [ "$go_rc" -ne 0 ]; then
		echo
		echo "**The check itself failed** (go test exit $go_rc, $expired expired row(s) listed above may be incomplete):"
		echo '```'
		go_failure_lines
		echo '```'
	fi
}
go_failure_lines() {
	local n
	n=$(grep -cE -- '--- FAIL|^FAIL|panic:|cannot|undefined' "$work/go.log" || true)
	if [ "$n" -gt 0 ]; then
		grep -E -- '--- FAIL|^FAIL|panic:|cannot|undefined' "$work/go.log" | head -20
	else
		echo "(no recognised failure line; last lines of go test output)"
		tail -n 20 "$work/go.log"
	fi
}
if [ -n "$out" ]; then report >"$out"; else report; fi
echo "guard-expiry-report: $due due, $expired expired" >&2
if [ "$go_rc" -ne 0 ]; then
	echo "guard-expiry-report: the check itself failed (go test exit $go_rc):" >&2
	go_failure_lines >&2
	# not a verdict: with a failed run the expired rows may be incomplete
	[ "$expired" -eq 0 ] || exit 4
	exit 3
fi
[ "$expired" -eq 0 ] || exit 2
[ "$due" -eq 0 ] || exit 1
exit 0
