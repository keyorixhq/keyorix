#!/usr/bin/env bash
# scripts/ci/guard-expiry-report-test.sh -- offline calibration for
# scripts/guard-expiry-report.sh (PILOT-SCRIPTS-TAILS-5, remainder of #5326).
#
# The script is run in a throwaway fixture tree (one package that "calls"
# guardrules.CheckExpiry, a scripts/ci-test-legs.sh whose rows come from the
# environment) with a stub `go` first on PATH, so no real test runs and the
# calendar is the --today argument. Each case checks the exit code against the
# documented table (0 nothing due, 1 due, 2 expired, 3 the check itself failed or
# invalid input) and the Markdown report / stderr text.
#
# What it pins:
#   - a failed go test that an expired row does NOT explain wins over the expired
#     row (exit 3, failure printed before the table); a failure that is exactly
#     the expired row's own t.Errorf stays exit 2;
#   - a calendar-invalid --today or `added` date is invalid input (exit 3 and a
#     one-line message naming the value), not exit 1 ("something is due");
#   - any other crash of the script before its verdict is exit 3, never 1 or 2.
#
# Usage: scripts/ci/guard-expiry-report-test.sh   (from anywhere)
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$here/../guard-expiry-report.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0
fail=0
bad() {
	fail=$((fail + 1))
	printf 'FAIL: %s\n' "$1" >&2
}

tree="$work/tree"
mkdir -p "$tree/pkg/a" "$tree/scripts" "$work/bin"
printf 'package a\n\n// guardrules.CheckExpiry( is only searched for by text.\n' >"$tree/pkg/a/a_test.go"
cat >"$tree/scripts/ci-test-legs.sh" <<'EOF'
exclusion_entries() { [ -z "${FIXTURE_EXCLUSIONS:-}" ] || printf '%b\n' "$FIXTURE_EXCLUSIONS"; }
coverage_floor_exclusions() { [ -z "${FIXTURE_FLOOR:-}" ] || printf '%b\n' "$FIXTURE_FLOOR"; }
EOF
cat >"$work/bin/go" <<'EOF'
#!/usr/bin/env bash
# fixture go: GO_STUB_ROW is appended to the report file, GO_STUB_LOG is printed.
[ -z "${GO_STUB_ROW:-}" ] || printf '%b\n' "$GO_STUB_ROW" >>"$KEYORIX_GUARD_EXPIRY_REPORT"
[ -z "${GO_STUB_LOG:-}" ] || printf '%b\n' "$GO_STUB_LOG"
exit "${GO_STUB_RC:-0}"
EOF
chmod +x "$work/bin/go"

expired_row='expired\t-3\t2026-01-01\tdocs/x.tsv:1\tkey\treason\tTestExpiredNotExpired'
due_row='due\t4\t2026-12-15\tdocs/y.tsv:2\tkey2\treason\tTestDueNotExpired'
# What go prints for a test failing ONLY on its expired row (the t.Errorf in CheckExpiry).
expired_log='--- FAIL: TestExpiredNotExpired (0.00s)\n    a_test.go:9: docs/x.tsv:1: key expired on 2026-01-01 (reason)\nFAIL\nFAIL\texample.com/pkg/a\t0.010s\nFAIL'

n=0
# run_case NAME WANT_RC [VAR=value ...] -- [script args]
# Leaves stdout in $work/NAME.out, stderr in $work/NAME.err, the --out report in
# $work/NAME.md.
run_case() {
	local name=$1 want=$2 rc=0
	shift 2
	local envs=()
	while [ $# -gt 0 ] && [ "$1" != -- ]; do
		envs+=("$1")
		shift
	done
	[ "${1:-}" = -- ] && shift
	n=$((n + 1))
	(cd "$tree" && env PATH="$work/bin:$PATH" "${envs[@]}" bash "$script" --out "$work/$name.md" "$@" >"$work/$name.out" 2>"$work/$name.err") || rc=$?
	if [ "$rc" -ne "$want" ]; then
		bad "[$name] want exit $want, got $rc (stderr: $(tail -n 3 "$work/$name.err" | tr '\n' ' '))"
		return 1
	fi
	pass=$((pass + 1))
	return 0
}
# has FILE REGEX DESC / lacks FILE REGEX DESC
has() { grep -qE -- "$2" "$work/$1" || bad "[$1] $3: no match for /$2/"; }
lacks() { ! grep -qE -- "$2" "$work/$1" || bad "[$1] $3: unexpected /$2/"; }
# before FILE REGEX_A REGEX_B DESC: first match of A is on an earlier line than the first of B.
before() {
	local a b
	a=$(grep -nE -m1 -- "$2" "$work/$1" | cut -d: -f1)
	b=$(grep -nE -m1 -- "$3" "$work/$1" | cut -d: -f1)
	if [ -z "$a" ] || [ -z "$b" ] || [ "$a" -ge "$b" ]; then
		bad "[$1] $4: /$2/ (line ${a:-none}) is not before /$3/ (line ${b:-none})"
	fi
}

T=(--today 2026-12-11)

# --- controls: the documented verdicts that must keep working -----------------
run_case green 0 -- "${T[@]}" && has green.md 'No dated exemption expires within 7 days'
run_case due 1 "GO_STUB_ROW=$due_row" -- "${T[@]}" && has due.md '^\| due \|'
run_case expired 2 GO_STUB_RC=1 "GO_STUB_ROW=$expired_row" "GO_STUB_LOG=$expired_log" -- "${T[@]}" &&
	{ has expired.md '^\| expired \|'; lacks expired.md 'check itself failed' 'a failure that is only the expired row'; }
run_case fail-alone 3 GO_STUB_RC=2 'GO_STUB_LOG=--- FAIL: TestBoomNotExpired (0.00s)\nFAIL' -- "${T[@]}" && has fail-alone.md 'check itself failed'

# --- item 1: a failed check wins over an expired row --------------------------
# Another test failed (not the expired one), and one row is expired.
run_case fail-and-expired 3 GO_STUB_RC=1 "GO_STUB_ROW=$expired_row" \
	"GO_STUB_LOG=$expired_log\n--- FAIL: TestBoomNotExpired (0.00s)\n    b_test.go:5: unrelated failure" -- "${T[@]}" && {
	has fail-and-expired.md 'check itself failed'
	has fail-and-expired.md '^\| expired \|'
	before fail-and-expired.md 'check itself failed' '^\| state \|' 'failure printed before the expired rows'
	has fail-and-expired.err 'guard-expiry-report: .*check failed'
}
# The expired test also logged an error that is not its expiry line.
run_case extra-error 3 GO_STUB_RC=1 "GO_STUB_ROW=$expired_row" \
	'GO_STUB_LOG=--- FAIL: TestExpiredNotExpired (0.00s)\n    a_test.go:9: docs/x.tsv:1: key expired on 2026-01-01 (reason)\n    a_test.go:12: cannot open ledger\nFAIL' -- "${T[@]}" &&
	has extra-error.md 'check itself failed'
# A panic or a build failure has no "--- FAIL" line at all.
run_case panic-and-expired 3 GO_STUB_RC=2 "GO_STUB_ROW=$expired_row" 'GO_STUB_LOG=panic: runtime error: index out of range\nFAIL\texample.com/pkg/a\t0.010s' -- "${T[@]}" &&
	has panic-and-expired.md 'check itself failed'
run_case build-and-expired 3 GO_STUB_RC=1 "GO_STUB_ROW=$expired_row" 'GO_STUB_LOG=FAIL\texample.com/pkg/a [build failed]' -- "${T[@]}" &&
	has build-and-expired.md 'check itself failed'
run_case crash-and-expired 3 GO_STUB_RC=1 "GO_STUB_ROW=$expired_row" \
	"GO_STUB_LOG=$expired_log\nexit status 1\nFAIL\texample.com/pkg/b\t0.014s" -- "${T[@]}" &&
	has crash-and-expired.md 'check itself failed'
run_case killed-and-expired 3 GO_STUB_RC=1 "GO_STUB_ROW=$expired_row" \
	"GO_STUB_LOG=$expired_log\nsignal: killed\nFAIL\texample.com/pkg/b\t9.0s" -- "${T[@]}" &&
	has killed-and-expired.md 'check itself failed'

# --- item 2: invalid input is exit 3 with a message naming the value ----------
run_case bad-today 3 -- --today 2026-13-45 && {
	has bad-today.err '2026-13-45'
	has bad-today.md 'check itself failed'
	[ "$(wc -l <"$work/bad-today.err")" -eq 1 ] || bad "[bad-today] want a one-line message, got: $(cat "$work/bad-today.err")"
	lacks bad-today.err 'Traceback'
}
run_case bad-added-calendar 3 'FIXTURE_EXCLUSIONS=pkg/a$|TEMPORARY|reason|#1|2026-02-30' -- "${T[@]}" && {
	has bad-added-calendar.err '2026-02-30'
	lacks bad-added-calendar.err 'Traceback'
}
run_case bad-added-text 3 'FIXTURE_FLOOR=pkg/a$|TEMPORARY|reason|#1|not-a-date' -- "${T[@]}" && {
	has bad-added-text.err 'not-a-date'
	lacks bad-added-text.err 'Traceback'
}
# A PERMANENT row's date is never read, so junk there is not an error; a good
# stale TEMPORARY row still reports as expired (exit 2).
run_case perm-junk-ok 0 'FIXTURE_EXCLUSIONS=pkg/a$|PERMANENT|reason|#1|not-a-date' -- "${T[@]}"
run_case temp-expired 2 'FIXTURE_EXCLUSIONS=pkg/a$|TEMPORARY|reason|#1|2026-01-01' -- "${T[@]}" && has temp-expired.md '^\| expired \|'
# Any other crash before the verdict is not "something is due" either: the legs
# file is missing, and the --out file cannot be written.
mv "$tree/scripts/ci-test-legs.sh" "$tree/scripts/ci-test-legs.sh.off"
run_case legs-missing 3 -- "${T[@]}"
mv "$tree/scripts/ci-test-legs.sh.off" "$tree/scripts/ci-test-legs.sh"
run_case out-unwritable 3 -- "${T[@]}" --out /nonexistent-dir/report.md

echo "guard-expiry-report-test: $n cases, $fail failed"
[ "$fail" -eq 0 ]
