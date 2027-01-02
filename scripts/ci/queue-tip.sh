#!/usr/bin/env bash
# scripts/ci/queue-tip.sh -- the "queue-tip" check (QUEUE-TIP-CI-1): does this PR
# still hold together with the PRs already in the merge queue?
#
# The merge queue tests a PR on top of main AND every PR ahead of it. A PR that
# is green on its own branch can fail there (a generated file stale only in
# combination, a repo-wide static guard broken by a PR ahead). This script
# rebuilds that tree and re-runs the checks that failed that way:
#
#   (a) check out the main sha;
#   (b) read the queue entries in order (GraphQL mergeQueue(branch:"main"),
#       first 10, number + headRefOid), this PR excluded;
#   (c) merge each queued PR's head with --no-ff; one that does not merge
#       cleanly is skipped (the queue itself sorts it out);
#   (d) merge this PR's head; a conflict is a FAIL;
#   (e) re-run the faultstorage and state-map generators, FAIL on a diff;
#   (f) compile every package without linking (go list -export ./...);
#   (g) the guard packages in QT_GUARDS below;
#   (h) the generated OpenAPI clients, only if the merged tree differs from
#       main in an OpenAPI input.
#
# It is the single source of the check: .github/workflows/queue-tip.yml only
# calls it, so a local run in a clean clone gives the same verdict. Ported from
# the coordinator preflight's queue-tip stage (bin/preflight.sh, outside this
# repo); deliberate differences are listed at the end of this header.
#
# Usage:
#   queue-tip.sh [--queue-file F] PR HEAD_SHA MAIN_SHA
#       Run the check in the current clone (it must be clean: the script
#       checks out and merges). Without --queue-file the queue is read with
#       `gh api graphql` (needs GH_TOKEN). F holds "NUMBER HEAD_SHA" lines in
#       queue order, as --read-queue prints them.
#   queue-tip.sh --read-queue PR
#       Print the queue as "NUMBER HEAD_SHA" lines, PR excluded. Runs no code
#       from any PR; the workflow calls it before anything is merged, so the
#       token never shares a step with PR code.
#   queue-tip.sh --parse-queue PR < graphql-response.json
#   queue-tip.sh --self-test
#       Offline tests of the parsing, the FAIL line and the guard selection
#       (scripts/ci/queue_tip_test.go runs them in the Go suite).
# PR, HEAD_SHA and MAIN_SHA may also come from QT_PR, QT_HEAD and QT_MAIN.
#
# Output: progress lines "queue-tip: ...", the tail of a failing command's log,
# and as the LAST line either "PASS" (exit 0) or "FAIL: <reason>" (exit 1).
# "FAIL: infra: ..." means the check could not run (bad input, git or GitHub
# unreachable, dirty tree); it is not a verdict on the PR.
#
# Not covered: web/src/types/api-generated.ts (web-ci checks it), linking
# (CI's go build ./... links), anything outside QT_GUARDS.
#
# Differences from the preflight stage, on purpose:
#   - a queued PR is merged at the headRefOid the queue reports (what the queue
#     tests), not at whatever pull/N/head points to a moment later;
#   - "this PR's change" is diffed from the merge base (MAIN...HEAD), not
#     main's tip, so a PR behind main is not credited with main's changes;
#   - a generator that fails to run is a FAIL here (preflight ignored it and
#     relied on the build step);
#   - a failing guard package with no "--- FAIL" line (a test build error, a
#     timeout) is a FAIL with that said; preflight called it host noise, which
#     a GitHub runner is not;
#   - it also runs when the queue is empty (the tree is then main + this PR).
#
# The body is one function called on the last line: the script checks out
# other commits, and bash reads a script file as it goes, so everything must be
# parsed before the first checkout replaces this file on disk.

QT_GRAPHQL='{repository(owner:"keyorixhq",name:"keyorix"){mergeQueue(branch:"main"){entries(first:10){nodes{pullRequest{number headRefOid}}}}}}'
# Same rule as preflight's api_fresh: the spec and the committed Go clients.
QT_APIRX='^(server/http/handlers/openapi\.yaml|(cli|migrate)/internal/apiclient/|(cli|migrate)/Makefile)'
# Guard packages run on the queue-tip tree, one per line:
#   "<dir>"          the package's static (source-scanning) guards, by name;
#   "<dir> <regex>"  that go test -run regex.
QT_GUARDS='./internal/core
./scripts/ci
./scripts/ci/guardinputs ^TestADRTextOnlySkipsNoLedgerTestThatReadsIt$'
QT_ME='queue-tip'

qt_log() { printf '%s: %s\n' "$QT_ME" "$*"; }

# One line, always: the reason may come from command output.
qt_fail_line() { printf 'FAIL: %s\n' "$(printf '%s' "$*" | tr '\r\n\t' '   ' | sed 's/  */ /g; s/ $//')"; }

qt_resume_commands() {
  if [ -n "${QT_STOP_TOKEN:-}" ]; then printf '::%s::\n' "$QT_STOP_TOKEN"; QT_STOP_TOKEN=; fi
}

qt_fail() {
  qt_resume_commands
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '### queue-tip #%s\n\n%s\n' "${pr:-?}" "$(qt_fail_line "$@")" >> "$GITHUB_STEP_SUMMARY" 2>/dev/null || true
  fi
  qt_fail_line "$@"
  exit 1
}

qt_is_sha() { printf '%s' "$1" | grep -qE '^[0-9a-f]{40}$'; }
qt_is_num() { printf '%s' "$1" | grep -qE '^[1-9][0-9]{0,6}$'; }

# stdin: a GraphQL response; $1: this PR. Prints "NUMBER HEAD_SHA" per queued PR
# in queue order, this PR excluded. Fails (exit 1, reason on stderr) on an error
# response, a missing mergeQueue or a malformed entry: an unread queue must not
# look like an empty one.
qt_parse_queue() {
  local self=$1 raw lines
  raw=$(cat)
  if ! printf '%s' "$raw" | jq -e 'type == "object"' >/dev/null 2>&1; then
    echo "queue response is not JSON" >&2; return 1
  fi
  if printf '%s' "$raw" | jq -e '(.errors // []) | length > 0' >/dev/null; then
    echo "queue query returned errors: $(printf '%s' "$raw" | jq -c '[.errors[].message]')" >&2; return 1
  fi
  if ! printf '%s' "$raw" | jq -e '.data.repository.mergeQueue.entries.nodes | type == "array"' >/dev/null; then
    echo "queue response has no data.repository.mergeQueue.entries.nodes array" >&2; return 1
  fi
  lines=$(printf '%s' "$raw" | jq -r '.data.repository.mergeQueue.entries.nodes[] | "\(.pullRequest.number) \(.pullRequest.headRefOid)"') || return 1
  printf '%s\n' "$lines" | while read -r n h; do
    [ -z "$n" ] && continue
    if ! qt_is_num "$n" || ! qt_is_sha "$h"; then
      echo "malformed queue entry: number=$n headRefOid=$h" >&2; return 1
    fi
    [ "$n" = "$self" ] && continue
    printf '%s %s\n' "$n" "$h"
  done
}

# $1: a package dir. Prints a go test -run regex of every Test func in its
# _test.go files that scan source code (import go/parser|go/ast|go/packages, or
# walk the tree): these "static guards" can be broken by a PR that never
# touches the package. Same rule as preflight's bin/static-guard-names.sh.
qt_static_guard_names() {
  local d=$1 f names=''
  for f in "$d"/*_test.go; do
    [ -f "$f" ] || continue
    grep -qE '"go/(parser|ast|packages)"|WalkDir\(|filepath\.Walk\(' "$f" || continue
    names="$names
$(grep -oE '^func (Test[A-Za-z0-9_]+)\(t \*testing\.T\)' "$f" | sed -E 's/func (Test[A-Za-z0-9_]+).*/\1/')"
  done
  names=$(printf '%s\n' "$names" | grep . | sort -u | tr '\n' '|' | sed 's/|$//')
  [ -n "$names" ] && printf '^(%s)$\n' "$names"
  return 0
}

# $1 package dir, $2 regex, $3 changed file names (newline separated).
# TestSelectAffected_* (scripts/ci) test the CI selector and spawn go list over
# the module; they run only when the change touches something the selector
# reads. Same rule as preflight's sel_rx. Prints the regex (possibly empty).
qt_sel_rx() {
  local d=$1 rx=$2 ch=$3 nrx
  if [ "$d" != ./scripts/ci ] || printf '%s\n' "$ch" | grep -qE '^(scripts/ci/|\.github/|go\.(mod|sum)$|scripts/[^/]*\.sh$)'; then
    printf '%s\n' "$rx"; return 0
  fi
  nrx=$(printf '%s' "$rx" | sed -E 's/TestSelectAffected_[A-Za-z0-9_]+\|?//g; s/\|+\)/)/; s/\(\|+/(/; s/\|\|+/|/g')
  case $nrx in '^()$'|'^($') nrx= ;; esac
  printf '%s\n' "$nrx"
}

# $1 package dir: the directory holding its go.mod ("." for the root module).
qt_module_of() {
  local m=$1
  while [ "$m" != "." ] && [ ! -f "$m/go.mod" ]; do m=$(dirname "$m"); done
  printf '%s\n' "$m"
}

qt_failed_tests() { grep -- '--- FAIL' "$1" | sed -E 's/^[[:space:]]*--- FAIL: ([^ ]+).*/\1/' | head -5 | tr '\n' ' '; }

# The tail of a log written by PR code, with workflow commands stopped already.
qt_show_tail() { echo "----- last 40 lines of $1 -----"; tail -n 40 "$1"; echo "-----"; }

qt_read_queue() {
  local self=$1 raw
  command -v gh >/dev/null || { echo "gh not installed" >&2; return 1; }
  raw=$(gh api graphql -f query="$QT_GRAPHQL" 2>&1) || { echo "gh api graphql failed: $raw" >&2; return 1; }
  echo "$QT_ME: queue response: $(printf '%s' "$raw" | jq -c . 2>/dev/null || printf '%s' "$raw")" >&2
  printf '%s' "$raw" | qt_parse_queue "$self"
}

qt_check() {
  local qfile=$1 queue qn qh inq='' skipped='' changed gocode tipdiff L entry d rx m rel gw out
  pr=$2 head=$3 main=$4
  qt_is_num "$pr" || qt_fail "infra: PR number '$pr' is not a number"
  qt_is_sha "$head" || qt_fail "infra: head '$head' is not a 40-hex commit sha"
  qt_is_sha "$main" || qt_fail "infra: main '$main' is not a 40-hex commit sha"
  for t in git go jq; do command -v $t >/dev/null || qt_fail "infra: $t not installed"; done
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || qt_fail "infra: not inside a git clone"
  cd "$(git rev-parse --show-toplevel)" || qt_fail "infra: cannot cd to the clone root"
  [ -z "$(git status --porcelain --untracked-files=no)" ] || qt_fail "infra: the clone has local changes; run in a clean clone (the check checks out and merges)"

  L=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/queue-tip.XXXXXX") || qt_fail "infra: mktemp failed"
  qt_log "PR #$pr head $head on main $main; logs in $L"

  # (b) first, before any PR code is in the tree.
  if [ -n "$qfile" ]; then
    [ -r "$qfile" ] || qt_fail "infra: queue file $qfile not readable"
    queue=$(grep -v '^#' "$qfile" | grep -vE "^$pr " | grep .) || queue=
    printf '%s\n' "$queue" | while read -r qn qh; do
      [ -z "$qn" ] && continue
      { qt_is_num "$qn" && qt_is_sha "$qh"; } || { echo "bad line: $qn $qh"; exit 1; }
    done | grep -q . && qt_fail "infra: queue file $qfile has a line that is not 'NUMBER SHA'"
    qt_log "queue from $qfile: $(printf '%s' "$queue" | awk '{printf "#%s ", $1}')"
  else
    queue=$(qt_read_queue "$pr" 2>"$L/queue.err") || qt_fail "infra: cannot read the merge queue: $(tail -n 1 "$L/queue.err")"
    cat "$L/queue.err"
    qt_log "queue: $(printf '%s' "$queue" | awk '{printf "#%s ", $1}')"
  fi

  # Everything below merges and runs code from the PRs. Stop workflow commands
  # so nothing they print can drive the runner; resumed for the verdict.
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    QT_STOP_TOKEN="qt-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    printf '::stop-commands::%s\n' "$QT_STOP_TOKEN"
  fi

  # (a)
  git cat-file -e "$main^{commit}" 2>/dev/null || git fetch -q --no-tags origin "$main" 2>>"$L/git.log" \
    || qt_fail "infra: cannot fetch main $main"
  git checkout -q --detach "$main" 2>>"$L/git.log" || qt_fail "infra: cannot check out main $main"
  git config --get user.email >/dev/null 2>&1 || export GIT_AUTHOR_NAME=queue-tip GIT_AUTHOR_EMAIL=queue-tip@localhost GIT_COMMITTER_NAME=queue-tip GIT_COMMITTER_EMAIL=queue-tip@localhost

  # (c)
  while read -r qn qh <&3; do
    [ -z "$qn" ] && continue
    git fetch -q --no-tags origin "pull/$qn/head" 2>>"$L/git.log" || true
    git cat-file -e "$qh^{commit}" 2>/dev/null || git fetch -q --no-tags origin "$qh" 2>>"$L/git.log" \
      || { qt_log "skip queued #$qn: head $qh not fetchable"; skipped="$skipped #$qn"; continue; }
    if git merge -q --no-edit --no-ff "$qh" >>"$L/git.log" 2>&1; then
      inq="$inq #$qn"
    else
      git merge --abort 2>/dev/null || git reset -q --hard
      qt_log "skip queued #$qn: does not merge cleanly onto main +${inq:- nothing}"
      skipped="$skipped #$qn"
    fi
  done 3<<EOF
$queue
EOF
  qt_log "merged queued PRs:${inq:- none}${skipped:+; skipped:$skipped}"

  # (d)
  git fetch -q --no-tags origin "pull/$pr/head" 2>>"$L/git.log" || true
  git cat-file -e "$head^{commit}" 2>/dev/null || git fetch -q --no-tags origin "$head" 2>>"$L/git.log" \
    || qt_fail "infra: head $head of #$pr not fetchable"
  if ! git merge -q --no-edit --no-ff "$head" >>"$L/git.log" 2>&1; then
    qt_log "conflicting files: $(git diff --name-only --diff-filter=U | tr '\n' ' ')"
    git merge --abort 2>/dev/null || git reset -q --hard
    qt_fail "conflicts with the PRs already in the merge queue"
  fi
  qt_log "queue-tip tree: main +${inq:- (no queued PRs)} + #$pr = $(git rev-parse HEAD)"

  changed=$(git diff --name-only "$main...$head")
  gocode=$(printf '%s\n' "$changed" | grep -c '\.go$')
  if [ "$gocode" -eq 0 ] && ! printf '%s\n' "$changed" | grep -qE "$QT_APIRX"; then
    qt_log "skip generators, build, guards: #$pr changes no .go file and no OpenAPI input (same rule as preflight)"
    qt_resume_commands; echo PASS; return 0
  fi

  # (e)
  if [ -d internal/faultstorage/gen ]; then
    qt_log "generator: go run ./internal/faultstorage/gen"
    go run ./internal/faultstorage/gen >"$L/gen-faultstorage.log" 2>&1 \
      || { qt_show_tail "$L/gen-faultstorage.log"; qt_fail "queue-tip: go run ./internal/faultstorage/gen fails together with the queued PRs"; }
    git diff --quiet -- internal/faultstorage/faulty_storage_generated.go \
      || { git diff --stat -- internal/faultstorage/faulty_storage_generated.go; qt_fail "queue-tip: faulty_storage_generated.go stale together with the queued PRs"; }
  else
    qt_log "skip faultstorage generator: internal/faultstorage/gen not in the tree"
  fi
  if [ -d cmd/statemapgen ]; then
    qt_log "generator: go run ./cmd/statemapgen"
    go run ./cmd/statemapgen >"$L/gen-statemap.log" 2>&1 \
      || { qt_show_tail "$L/gen-statemap.log"; qt_fail "queue-tip: go run ./cmd/statemapgen fails together with the queued PRs"; }
    git diff --quiet -- docs/state-map/stores.tsv \
      || { git diff --stat -- docs/state-map/stores.tsv; qt_fail "queue-tip: docs/state-map/stores.tsv stale together with the queued PRs"; }
    git checkout -q -- docs/state-map 2>/dev/null
  else
    qt_log "skip state-map generator: cmd/statemapgen not in the tree"
  fi

  # (f) compiles every root-module package without linking (preflight NOLINK-1).
  qt_log "compile: go list -export ./..."
  go list -export -f '' ./... >/dev/null 2>"$L/build.log" \
    || { qt_show_tail "$L/build.log"; qt_fail "queue-tip: go build ./... fails together with the queued PRs"; }

  # (g)
  while read -r entry <&3; do
    [ -z "$entry" ] && continue
    d=${entry%% *}; rx=
    case $entry in *' '*) rx=${entry#* } ;; esac
    [ -d "$d" ] || { qt_log "skip guards $d: not in the tree"; continue; }
    [ -n "$rx" ] || rx=$(qt_static_guard_names "$d")
    rx=$(qt_sel_rx "$d" "$rx" "$changed")
    [ -n "$rx" ] || { qt_log "skip guards $d: no test selected"; continue; }
    m=$(qt_module_of "$d"); rel=${d#"$m"}; rel=".${rel}"; gw=
    [ "$m" != "." ] && gw=off
    out="$L/guards-$(printf '%s' "$d" | tr -c 'A-Za-z0-9\n' '_').log"
    qt_log "guards $d: go test -run '$rx'"
    if ! (cd "$m" && GOWORK=${gw:-${GOWORK:-}} go test -count=1 -timeout 600s -run "$rx" "./${rel#./}") >"$out" 2>&1 </dev/null; then
      qt_show_tail "$out"
      names=$(qt_failed_tests "$out")
      qt_fail "queue-tip static guards ($d) together with the queued PRs: ${names:-no failing test name captured (test build error or timeout, see the log above)}"
    fi
  done 3<<EOF
$QT_GUARDS
EOF

  # (h)
  tipdiff=$(git diff --name-only "$main" HEAD)
  if printf '%s\n' "$tipdiff" | grep -qE "$QT_APIRX"; then
    for m in cli migrate; do
      [ -f "$m/internal/apiclient/generated_fresh_test.go" ] || { qt_log "skip $m client freshness: no generated_fresh_test.go"; continue; }
      qt_log "OpenAPI client freshness: $m"
      (cd "$m" && GOWORK=off go test -count=1 -timeout 600s -run '^TestGeneratedClient_IsFresh$' ./internal/apiclient) >"$L/api-$m.log" 2>&1 \
        || { qt_show_tail "$L/api-$m.log"; qt_fail "queue-tip, together with the queued PRs: $m/internal/apiclient generated client stale against openapi.yaml (make -C $m client)"; }
    done
  else
    qt_log "skip OpenAPI client freshness: the tip changes no OpenAPI input"
  fi

  qt_resume_commands
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '### queue-tip #%s\n\nPASS (main +%s + #%s)\n' "$pr" "${inq:- no queued PRs}" "$pr" >> "$GITHUB_STEP_SUMMARY" 2>/dev/null || true
  fi
  echo PASS
}

qt_self_test() {
  local here td fails=0 got tmp
  here=$(cd "$(dirname "$0")" && pwd); td=$here/testdata/queue-tip
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/queue-tip-selftest.XXXXXX") || return 1
  ok() { echo "ok   $1"; }
  bad() { echo "FAIL $1"; fails=$((fails + 1)); }
  expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got [$2] want [$3]"; fi; }

  # Queue parsing: order kept, this PR dropped, nothing else.
  got=$(qt_parse_queue 1 < "$td/queue-two.json" | tr '\n' ';')
  expect "parse: two entries in queue order" "$got" "6383 5b8a60cde0725843546b86be652ca998b6680d20;6394 03611adb7a525c67c6505c76673ee93781ff7873;"
  got=$(qt_parse_queue 6394 < "$td/queue-two.json" | tr '\n' ';')
  expect "parse: this PR excluded" "$got" "6383 5b8a60cde0725843546b86be652ca998b6680d20;"
  got=$(qt_parse_queue 1 < "$td/queue-empty.json"); expect "parse: empty queue rc" "$?" 0
  expect "parse: empty queue prints nothing" "$got" ""
  for f in queue-errors.json queue-null.json queue-badsha.json; do
    if qt_parse_queue 1 < "$td/$f" >/dev/null 2>&1; then bad "parse: $f must be refused"; else ok "parse: $f refused"; fi
  done
  if printf 'not json' | qt_parse_queue 1 >/dev/null 2>&1; then bad "parse: non-JSON must be refused"; else ok "parse: non-JSON refused"; fi

  # FAIL line: one line, prefix kept, exit 1, and last on the output.
  got=$(qt_fail_line "$(printf 'a\nb\tc')"); expect "fail line is one line" "$got" "FAIL: a b c"
  got=$(bash "$here/queue-tip.sh" abc 0 0 2>&1); rc=$?
  expect "bad PR number: exit 1" "$rc" 1
  expect "bad PR number: last line" "$(printf '%s\n' "$got" | tail -n 1)" "FAIL: infra: PR number 'abc' is not a number"
  got=$(bash "$here/queue-tip.sh" 12 "$(printf 'a%.0s' 1 2 3)" 0 2>&1 | tail -n 1)
  expect "bad head sha: last line" "$got" "FAIL: infra: head 'aaa' is not a 40-hex commit sha"
  got=$(env QT_PR=12 QT_HEAD=5b8a60cde0725843546b86be652ca998b6680d2Z QT_MAIN=x bash "$here/queue-tip.sh" 2>&1 | tail -n 1)
  expect "env inputs are validated too" "$got" "FAIL: infra: head '5b8a60cde0725843546b86be652ca998b6680d2Z' is not a 40-hex commit sha"
  printf '6383 5b8a60cde0725843546b86be652ca998b6680d20\n6394 nope\n' > "$tmp/q.txt"
  got=$(cd "$tmp" && git init -q . && bash "$here/queue-tip.sh" --queue-file "$tmp/q.txt" 12 5b8a60cde0725843546b86be652ca998b6680d20 5b8a60cde0725843546b86be652ca998b6680d20 2>&1 | tail -n 1)
  expect "malformed queue file refused" "$got" "FAIL: infra: queue file $tmp/q.txt has a line that is not 'NUMBER SHA'"

  # Static guard names: only source-scanning test files, Test funcs only.
  mkdir -p "$tmp/pkg"
  cp "$td/scan_test.go.txt" "$tmp/pkg/scan_test.go"; cp "$td/plain_test.go.txt" "$tmp/pkg/plain_test.go"
  expect "static guard names" "$(qt_static_guard_names "$tmp/pkg")" '^(TestScansSource|TestWalksTree)$'
  mkdir -p "$tmp/none"; cp "$td/plain_test.go.txt" "$tmp/none/plain_test.go"
  expect "no static guards: empty regex" "$(qt_static_guard_names "$tmp/none")" ""

  # TestSelectAffected_* kept only when the change touches a selector input.
  rx='^(TestA|TestSelectAffected_X|TestB|TestSelectAffected_Y)$'
  expect "sel: other package untouched" "$(qt_sel_rx ./internal/core "$rx" 'x.go')" "$rx"
  expect "sel: selector input kept" "$(qt_sel_rx ./scripts/ci "$rx" 'scripts/ci/x.py')" "$rx"
  expect "sel: go.sum kept" "$(qt_sel_rx ./scripts/ci "$rx" 'go.sum')" "$rx"
  expect "sel: dropped otherwise" "$(qt_sel_rx ./scripts/ci "$rx" 'internal/core/x.go')" '^(TestA|TestB)$'
  expect "sel: nothing left" "$(qt_sel_rx ./scripts/ci '^(TestSelectAffected_X)$' 'internal/core/x.go')" ""

  # The guard list names existing packages (a typo would silently skip one).
  root=$(cd "$here/../.." && pwd)
  while read -r entry; do
    d=${entry%% *}
    if [ -d "$root/$d" ]; then ok "guard package $d exists"; else bad "guard package $d does not exist"; fi
  done <<EOF
$QT_GUARDS
EOF

  rm -r "$tmp"
  if [ "$fails" -ne 0 ]; then echo "queue-tip self-test: $fails failed"; return 1; fi
  echo "queue-tip self-test: all passed"
}

qt_main() {
  local qfile=
  case ${1:-} in
    --self-test) command -v jq >/dev/null || { echo "jq not installed"; exit 2; }; qt_self_test; exit $? ;;
    --read-queue) shift; qt_is_num "${1:-}" || { echo "usage: $0 --read-queue PR" >&2; exit 2; }; qt_read_queue "$1" || { echo "FAIL: infra: cannot read the merge queue" >&2; exit 1; }; exit 0 ;;
    --parse-queue) shift; qt_parse_queue "${1:?usage: $0 --parse-queue PR}"; exit $? ;;
    --queue-file) qfile=${2:-}; shift 2 || true ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  esac
  qt_check "$qfile" "${1:-${QT_PR:-}}" "${2:-${QT_HEAD:-}}" "${3:-${QT_MAIN:-}}"
}

qt_main "$@"; exit $?
