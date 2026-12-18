#!/usr/bin/env bash
# Tests for mutation-resumable.sh with a FAKE gremlins (no real mutation run).
# The fake finds the one file the driver did not exclude with -E, derives a
# deterministic verdict set from that file's content (cksum), writes canned
# gremlins-shaped JSON to the -o path, and can sleep (FAKE_SLEEP seconds).
# What this does NOT verify: real gremlins flag syntax/behaviour, that -E
# regexes select exactly one file in gremlins' own matcher (the fake uses
# bash ERE), real timing, or the per-file coverage-pass overhead.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRIVER="$HERE/mutation-resumable.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/mutres-test.XXXXXX")"
trap 'rm -rf "$T"' EXIT
fails=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fails=$((fails+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1  [$2]"; fi; }

cat >"$T/gremlins" <<'FAKE'
#!/usr/bin/env bash
if [[ "${1:-}" == version ]]; then echo "gremlins ${FAKE_VERSION:-0.6.0-fake}"; exit 0; fi
excl=() out="" pkg=""
shift
while [[ $# -gt 0 ]]; do
  case "$1" in -E) excl+=("$2"); shift 2 ;; -o) out="$2"; shift 2 ;; --workers|--timeout-coefficient) shift 2 ;; -*) shift ;; *) pkg="$1"; shift ;; esac
done
target=""
while IFS= read -r f; do
  keep=1; for re in "${excl[@]}"; do [[ "$f" =~ $re ]] && keep=0; done
  ((keep)) && target="$f"
done < <(cd "$PWD" && find "${pkg#./}" -name '*.go' ! -name '*_test.go' | sort)
if [[ -n "${FAKE_IGNORE_E:-}" ]]; then  # a gremlins whose -E let every file through
  files=$(cd "$PWD" && find "${pkg#./}" -name '*.go' ! -name '*_test.go' | sort)
  echo "$files" >>"${FAKE_LOG:-/dev/null}"
  js=""; for f in $files; do js+="{\"file_name\":\"$f\",\"mutations\":[{\"line\":1,\"column\":1,\"type\":\"X\",\"status\":\"KILLED\"}]},"; done
  printf '{"go_module":"x","files":[%s]}\n' "${js%,}" >"$out"; exit 10
fi
echo "$target" >>"${FAKE_LOG:-/dev/null}"
# zero mutants: like gremlins v0.6.0, exit 0 and write no -o file
grep -q NOMUT "$target" && { echo "No results to report."; exit 0; }
[[ -n "${FAKE_SLEEP:-}" ]] && sleep "$FAKE_SLEEP"
n=$(cksum <"$target" | cut -d' ' -f1)
st=(KILLED LIVED "NOT COVERED" "TIMED OUT")
[[ -n "${FAKE_ALL_LIVED:-}" ]] && st=(LIVED LIVED LIVED LIVED)
muts=""
for i in 0 1 2 3 4 5; do muts+="{\"line\":$((i+1)),\"column\":1,\"type\":\"ARITHMETIC_BASE\",\"status\":\"${st[$(( (n+i*i) % 4 ))]}\"},"; done
printf '{"go_module":"x","files":[{"file_name":"%s","mutations":[%s]}]}\n' "$target" "${muts%,}" >"$out"
exit 10
FAKE
chmod +x "$T/gremlins"

mkrepo() { # dir
  rm -rf "$1"; mkdir -p "$1/pkg/sub" "$1/pkg/testdata"
  for n in a b c; do printf 'package pkg\nfunc %s() int { return 1 }\n' "$n" >"$1/pkg/$n.go"; done
  printf 'package sub\nfunc d() {}\n' >"$1/pkg/sub/d.go"
  printf 'package pkg\n' >"$1/pkg/a_test.go"; echo fixture >"$1/pkg/testdata/f.txt"
}
run() { # repo ledger args...
  local repo="$1" led="$2"; shift 2
  (cd "$repo" && KEYORIX_REPO="$repo" GREMLINS="$T/gremlins" "$DRIVER" --ledger "$led" "$@")
}
count() { compgen -G "$1/*--*.json" | wc -l; }

R="$T/repo"; L="$T/ledger"; mkrepo "$R"; export FAKE_LOG="$T/calls"

# 1. full run records every file, one gremlins call per file
: >"$FAKE_LOG"; run "$R" "$L" --package pkg >"$T/o1" 2>&1
check "full run writes one ledger entry per file (4)" '[[ $(count "$L") -eq 4 ]]'
check "one gremlins invocation per file, each file exactly once" '[[ $(sort -u "$FAKE_LOG" | wc -l) -eq 4 && $(wc -l <"$FAKE_LOG") -eq 4 ]]'
check "the fake saw exactly the file under test (the -E set excluded the other 3)" '[[ -z "$(grep -vE "^pkg/(a|b|c|sub/d)\.go$" "$FAKE_LOG")" ]]'

# 2. skip of finished files
: >"$FAKE_LOG"; run "$R" "$L" --package pkg >"$T/o2" 2>&1
check "second run skips everything (no gremlins call)" '[[ ! -s "$FAKE_LOG" ]]'

# 3. key change when a file changes -> only that file reruns
echo '// changed' >>"$R/pkg/b.go"; : >"$FAKE_LOG"; run "$R" "$L" --package pkg >"$T/o3" 2>&1
check "changed file reruns, others skipped" '[[ "$(cat "$FAKE_LOG")" == "pkg/b.go" ]]'

# 4. key change when a test file changes -> everything reruns
echo '// t' >>"$R/pkg/a_test.go"; : >"$FAKE_LOG"; run "$R" "$L" --package pkg >"$T/o4" 2>&1
check "test-file change invalidates all four keys" '[[ $(wc -l <"$FAKE_LOG") -eq 4 ]]'
echo changed >"$R/pkg/testdata/f.txt"; : >"$FAKE_LOG"; run "$R" "$L" --package pkg >"$T/o4b" 2>&1
check "testdata change invalidates all four keys" '[[ $(wc -l <"$FAKE_LOG") -eq 4 ]]'

# 5. gremlins version and flags are part of the key
: >"$FAKE_LOG"; FAKE_VERSION=0.7.0 run "$R" "$L" --package pkg >"$T/o5" 2>&1
check "gremlins version change invalidates" '[[ $(wc -l <"$FAKE_LOG") -eq 4 ]]'
: >"$FAKE_LOG"; run "$R" "$L" --package pkg -- --workers 2 >"$T/o6" 2>&1
check "flag change invalidates" '[[ $(wc -l <"$FAKE_LOG") -eq 4 ]]'

# 6. --strict: a sibling source change invalidates the others; default does not
R2="$T/repo2"; L2="$T/ledger2"; mkrepo "$R2"
run "$R2" "$L2" --package pkg --strict >/dev/null 2>&1
echo '// x' >>"$R2/pkg/c.go"; : >"$FAKE_LOG"; run "$R2" "$L2" --package pkg --strict >/dev/null 2>&1
check "--strict: sibling source change reruns all" '[[ $(wc -l <"$FAKE_LOG") -eq 4 ]]'
L3="$T/ledger3"; run "$R2" "$L3" --package pkg >/dev/null 2>&1
echo '// y' >>"$R2/pkg/c.go"; : >"$FAKE_LOG"; run "$R2" "$L3" --package pkg >/dev/null 2>&1
check "default: sibling source change reruns only that file" '[[ "$(cat "$FAKE_LOG")" == "pkg/c.go" ]]'

# 7. kill mid-run, resume; verdicts identical to an uninterrupted run; no partial entry
R4="$T/repo4"; LU="$T/ledger-uninterrupted"; LK="$T/ledger-killed"; mkrepo "$R4"
run "$R4" "$LU" --package pkg >/dev/null 2>&1
: >"$FAKE_LOG"
( cd "$R4" && FAKE_SLEEP=1 KEYORIX_REPO="$R4" GREMLINS="$T/gremlins" "$DRIVER" --ledger "$LK" --package pkg >"$T/ok" 2>&1 ) &
dpid=$!
for _ in $(seq 1 100); do [[ $(count "$LK") -ge 1 ]] && break; sleep 0.1; done
kill -KILL "$dpid" 2>/dev/null; wait "$dpid" 2>/dev/null
sleep 1.5  # let the orphaned fake finish; it must not create a ledger entry
n_after_kill=$(count "$LK")
check "SIGKILL leaves between 1 and 3 finished entries" '[[ $n_after_kill -ge 1 && $n_after_kill -le 3 ]]'
check "no partial/temp entry visible to readers after SIGKILL" '[[ -z "$(ls "$LK" | grep -v -- "--[0-9a-f]\{64\}\.json$" | grep -v "^\.tmp-")" ]] && for f in "$LK"/*--*.json; do jq -e .result.files "$f" >/dev/null || exit 1; done'
: >"$FAKE_LOG"; run "$R4" "$LK" --package pkg >/dev/null 2>&1
check "resume runs only the missing files" '[[ $(wc -l <"$FAKE_LOG") -eq $((4 - n_after_kill)) ]]'
verd() { for f in "$1"/*--*.json; do jq -c '[.file, [.result.files[].mutations[].status]]' "$f"; done | sort; }
check "verdicts after kill+resume identical to uninterrupted run" '[[ "$(verd "$LU")" == "$(verd "$LK")" ]]'

# 8. SIGTERM: graceful, drops the file in progress, no entry, exit 130
R5="$T/repo5"; L5="$T/ledger5"; mkrepo "$R5"
( cd "$R5" && FAKE_SLEEP=3 KEYORIX_REPO="$R5" GREMLINS="$T/gremlins" exec "$DRIVER" --ledger "$L5" --package pkg >"$T/o8" 2>&1 ) &
dpid=$!; sleep 1; kill -TERM "$dpid"; wait "$dpid" 2>/dev/null; echo $? >"$T/rc8"
check "SIGTERM exits 130 and records nothing for the file in progress" '[[ "$(cat "$T/rc8")" == 130 && $(count "$L5") -eq 0 ]]'

# 9. --max-files, --dry-run
R6="$T/repo6"; L6="$T/ledger6"; mkrepo "$R6"
run "$R6" "$L6" --package pkg --max-files 2 >/dev/null 2>&1
check "--max-files 2 runs two files" '[[ $(count "$L6") -eq 2 ]]'
run "$R6" "$L6" --package pkg --dry-run >"$T/dry" 2>&1
check "--dry-run lists 2 DONE, 2 TODO and the plan line; runs nothing" '[[ $(grep -c "^DONE" "$T/dry") -eq 2 && $(grep -c "^TODO" "$T/dry") -eq 2 && $(count "$L6") -eq 2 ]] && grep -q "plan: 2 to run, 2 already" "$T/dry"'
printf '# list\npkg/a.go\npkg/c.go\n' >"$T/list"
L7="$T/ledger7"; : >"$FAKE_LOG"; run "$R6" "$L7" --package pkg --files-from "$T/list" >/dev/null 2>&1
check "--files-from limits the files" '[[ $(count "$L7") -eq 2 && $(wc -l <"$FAKE_LOG") -eq 2 ]]'

# 10. report totals equal the ledger; stale marking; usable result missing is not recorded
run "$R4" "$LU" --package pkg --report >"$T/rep" 2>&1
sumjq() { jq -r --arg s "$1" '[.result.files[].mutations[] | select(.status==$s)] | length' "$LU"/*--*.json | paste -sd+ - | bc; }
tot=$(grep '^TOTAL' "$T/rep")
check "report TOTAL row equals ledger counts" '[[ "$(echo $tot)" == "TOTAL $(sumjq KILLED) $(sumjq LIVED) $(sumjq "NOT COVERED") $(sumjq "TIMED OUT") 4 files" ]]'
check "report shows 4 current rows with dates" '[[ $(grep -c "current" "$T/rep") -eq 4 && $(grep -c "20[0-9][0-9]-" "$T/rep") -ge 4 ]]'
echo '// z' >>"$R4/pkg/a.go"; run "$R4" "$LU" --package pkg --report >"$T/rep2" 2>&1
check "report marks the changed file stale" 'grep "pkg/a.go" "$T/rep2" | grep -q stale'

R8="$T/repo8"; L8="$T/ledger8"; mkrepo "$R8"
cat >"$T/gremlins-broken" <<'B'
#!/usr/bin/env bash
[[ "$1" == version ]] && { echo broken; exit 0; }
exit 1
B
chmod +x "$T/gremlins-broken"
( cd "$R8" && KEYORIX_REPO="$R8" GREMLINS="$T/gremlins-broken" "$DRIVER" --ledger "$L8" --package pkg >/dev/null 2>&1 ); rc=$?
check "gremlins without a result is not recorded and the driver exits non-zero" '[[ $rc -ne 0 && $(count "$L8") -eq 0 ]]'

# 11. M1: a file with zero mutants (exit 0, no -o file) is recorded once, then skipped
R9="$T/repo9"; L9="$T/ledger9"; mkrepo "$R9"; printf 'package pkg\n// NOMUT\n' >"$R9/pkg/types.go"
: >"$FAKE_LOG"; run "$R9" "$L9" --package pkg >"$T/o11" 2>&1; rc=$?
check "zero-mutant file: first run exits 0 and records it (5 entries)" '[[ $rc -eq 0 && $(count "$L9") -eq 5 ]]'
check "zero-mutant entry is flagged no_mutants with empty files" 'jq -e ".no_mutants == true and (.result.files|length)==0" "$L9"/pkg_types_go--*.json >/dev/null'
: >"$FAKE_LOG"; run "$R9" "$L9" --package pkg >"$T/o11b" 2>&1; rc=$?
check "zero-mutant file: second run makes no gremlins call and exits 0" '[[ $rc -eq 0 && ! -s "$FAKE_LOG" ]]'
check "report counts the zero-mutant file as a current row" 'run "$R9" "$L9" --package pkg --report | grep "pkg/types.go" | grep -q current'
# L4: a target outside --package is rejected, not recorded as done
printf 'pkg/a.go\nother/x.go\n' >"$T/badlist"; L10="$T/ledger10"; mkdir -p "$R9/other"; echo 'package other' >"$R9/other/x.go"
run "$R9" "$L10" --package pkg --files-from "$T/badlist" >"$T/o11c" 2>&1; rc=$?
check "--files-from entry outside --package is rejected (exit 2, nothing recorded)" '[[ $rc -eq 2 && $(count "$L10") -eq 0 ]] && grep -q "not under --package" "$T/o11c"'

# 12. M2: slug collision pkg/grpc_server.go vs pkg/grpc/server.go; the first one's output must not be reused
R11="$T/repo11"; L11="$T/ledger11"; mkrepo "$R11"; mkdir -p "$R11/pkg/grpc"
printf 'package grpc\nfunc S() int { return 2 }\n' >"$R11/pkg/grpc/server.go"
printf 'package pkg\n// NOMUT\n' >"$R11/pkg/grpc_server.go"
run "$R11" "$L11" --package pkg >"$T/o12" 2>&1; rc=$?
check "slug collision: every entry holds only its own file's verdicts" 'jq -s -e "all(.[]; .file as \$f | all(.result.files[]; .file_name == \$f))" "$L11"/*--*.json >/dev/null'
check "slug collision: zero-mutant partner recorded with empty result" '[[ $rc -eq 0 ]] && jq -e "select(.file==\"pkg/grpc_server.go\") | .result.files|length==0" "$L11"/*--*.json >/dev/null'
# a gremlins that ignores -E returns several files: fail closed
R12="$T/repo12"; L12="$T/ledger12"; mkrepo "$R12"
FAKE_IGNORE_E=1 run "$R12" "$L12" --package pkg >"$T/o12b" 2>&1; rc=$?
check "result naming other files is not recorded, FAILED, exit 1" '[[ $rc -eq 1 && $(count "$L12") -eq 0 ]] && grep -q "result names other files" "$T/o12b"'

# 13. M3: report prefers the entry matching the current key over a newer non-matching one
R13="$T/repo13"; L13="$T/ledger13"; mkrepo "$R13"
run "$R13" "$L13" --package pkg --files-from <(echo pkg/a.go) >/dev/null 2>&1
sleep 1.1
FAKE_ALL_LIVED=1 run "$R13" "$L13" --package pkg --files-from <(echo pkg/a.go) -- --workers 2 >/dev/null 2>&1
run "$R13" "$L13" --package pkg --files-from <(echo pkg/a.go) --report >"$T/rep13" 2>&1
check "report row for a file with an older current entry and a newer stale one is current" 'grep "pkg/a.go" "$T/rep13" | grep -q current && ! grep "pkg/a.go" "$T/rep13" | grep -q stale'
check "that report row carries the current entry's verdicts (LIVED 0), not the newer entry's (LIVED 6)" '[[ "$(grep "pkg/a.go" "$T/rep13" | awk "{print \$3}")" == 0 ]]'

echo; if ((fails)); then echo "$fails FAILED"; exit 1; fi; echo "all passed"
