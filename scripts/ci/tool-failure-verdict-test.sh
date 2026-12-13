#!/usr/bin/env bash
# scripts/ci/tool-failure-verdict-test.sh -- calibration for guard scripts that
# must not read an internal tool failure as a business verdict
# (PILOT-SCRIPTS-TAILS-5 item 3, the class behind guard-expiry-report.sh's
# "go test failed" / python-crash mix-ups).
#
# Each script is run with a stub tool first on PATH (python3, go, git), once per
# outcome: the tool succeeds (green), the tool reports the real verdict (red,
# the script's documented verdict code and its verdict message), and the tool
# itself crashes (exit 2 with a message naming the tool, and NOT the verdict
# message). Before the fix:
#   check-growth-guards.sh       a crashed measurement printed "a package outgrew
#                                its ceiling" and exited 1;
#   airgap-dependency-guard.sh   a failed `go list` exited 1, the code documented
#                                for "forbidden package found";
#   cgo-dependency-guard.sh      a failed `git ls-files` emptied the Dockerfile
#                                list, so no Dockerfile was linted and the guard
#                                passed (fail-open).
#
# Usage: scripts/ci/tool-failure-verdict-test.sh   (from anywhere)
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
scripts=$(cd "$here/.." && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0
fail=0
bad() {
	fail=$((fail + 1))
	printf 'FAIL: %s\n' "$1" >&2
}

# stub NAME BODY: $work/bin/NAME, a script with BODY, first on PATH for run_case.
mkdir -p "$work/bin"
stub() {
	printf '#!/usr/bin/env bash\n%s\n' "$2" >"$work/bin/$1"
	chmod +x "$work/bin/$1"
}

# run_case DESC WANT_RC STDERR_MUST_MATCH STDERR_MUST_NOT_MATCH CMD...
run_case() {
	local desc=$1 want=$2 must=$3 mustnot=$4 rc=0 err="$work/err.txt"
	shift 4
	# From the repository root, where CI runs these scripts (the cgo guard's
	# module dirs are relative to it).
	(cd "$repo" && PATH="$work/bin:$PATH" "$@") >"$work/out.txt" 2>"$err" || rc=$?
	if [ "$rc" -ne "$want" ]; then
		bad "$desc: want exit $want, got $rc (stderr: $(tail -n 3 "$err" | tr '\n' ' '))"
		return
	fi
	if [ -n "$must" ] && ! grep -qiE -- "$must" "$err" "$work/out.txt"; then
		bad "$desc: output lacks /$must/ (stderr: $(tail -n 3 "$err" | tr '\n' ' '))"
		return
	fi
	if [ -n "$mustnot" ] && grep -qiE -- "$mustnot" "$err" "$work/out.txt"; then
		bad "$desc: output has /$mustnot/ (stderr: $(tail -n 3 "$err" | tr '\n' ' '))"
		return
	fi
	pass=$((pass + 1))
}

# --- check-growth-guards.sh: python3 is the measurement ------------------------
growth="$scripts/ci/check-growth-guards.sh"
stub python3 'echo "measured 9 packages under internal/ and server/; max files 12 (internal/x), max dependents 3 (internal/y)"'
run_case "growth: within ceilings" 0 'growth-guards OK' 'ERROR' bash "$growth"
stub python3 'echo "measured 9 packages under internal/ and server/; max files 300 (internal/x), max dependents 3 (internal/y)"
echo "FAIL internal/x: 300 non-test .go files, ceiling 260 (over by 40, 15.4%)"
exit 1'
run_case "growth: a package over its ceiling is the verdict" 1 'outgrew its ceiling' 'ERROR' bash "$growth"
stub python3 'echo "Traceback (most recent call last):" >&2
echo "subprocess.CalledProcessError: go list exited 1" >&2
exit 1'
run_case "growth: a crashed measurement is not a ceiling verdict" 2 'ERROR.*measur' 'outgrew its ceiling' bash "$growth"
stub python3 'exit 127'
run_case "growth: a missing measurement tool is not a ceiling verdict" 2 'ERROR.*measur' 'outgrew its ceiling' bash "$growth"

# --- airgap-dependency-guard.sh: go list is the input --------------------------
airgap="$scripts/airgap-dependency-guard.sh"
stub go 'printf "fmt\nnet/http\n"'
run_case "airgap: clean dependency list" 0 'OK' 'failed' bash "$airgap"
stub go 'printf "fmt\ngithub.com/aws/aws-sdk-go-v2/aws\n"'
run_case "airgap: a forbidden package is the verdict" 1 'forbidden' 'go list failed' bash "$airgap"
stub go 'echo "go: cannot load module" >&2
exit 1'
run_case "airgap: a failed go list is not a forbidden-package verdict" 2 'go list failed' 'forbidden cloud-SDK package' bash "$airgap"

# --- cgo-dependency-guard.sh: git ls-files finds the Dockerfiles ---------------
cgo="$scripts/cgo-dependency-guard.sh"
# Every `go list` reports only the one allowlisted cgo package (an allowlist
# entry nothing links any more is itself a violation).
stub go 'echo github.com/prometheus/client_golang/prometheus'
rm -f "$work/bin/git"
run_case "cgo: clean tree" 0 'cgo-dependency-guard: ok' 'git ls-files' bash "$cgo"
stub git 'echo "fatal: not a git repository" >&2
exit 128'
run_case "cgo: a failed git ls-files must not skip the Dockerfile lint" 2 'git ls-files' 'cgo-dependency-guard: ok' bash "$cgo"

echo "tool-failure-verdict-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
