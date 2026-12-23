#!/usr/bin/env bash
# Replay the committed fuzz seeds of the PostgreSQL-capable targets against a real
# PostgreSQL. Replay mode only: each target runs as `go test -run '^FuzzX$'` (the f.Add
# seeds plus testdata/fuzz/FuzzX), never with -fuzz, so nothing is mutated and nothing is
# written to a corpus. Target list: scripts/fuzz/pg-seed-replay.targets. Design and the
# draft CI job: docs/fuzzing/pg-seed-replay.md.
#
#   KEYORIX_TEST_PG_DSN=postgres://... scripts/fuzz/pg-seed-replay.sh
#   scripts/fuzz/pg-seed-replay.sh --kpg <dbname>      # local: database from `kpg dsn`
#   scripts/fuzz/pg-seed-replay.sh --list | --check-list
#   --allow-skip: do not fail on skipped-only targets (local role without SUPERUSER); CI must not use it
#   scripts/fuzz/pg-seed-replay.sh --only 'FuzzCross'  # extended regex on "<pkg> <Target>"
#
# Prints one line per target (PASS / FAIL / SKIP / EMPTY / NOPG / TIMEOUT / BUILD / NOTRUN)
# and a count. Output is deterministic (no timings, no paths of temp files); timings go to
# $OUT/timings.tsv. A target that only skips, replays no seed, or prints the explicit
# "KEYORIX_TEST_PG_DSN not set" marker is a failure. PASS does NOT prove PostgreSQL was
# used: NOPG catches only that marker (it cannot fire while the script exports the DSN).
# PostgreSQL reach rests on list membership, enforced by --check-list (the package's tests
# must reference KEYORIX_TEST_PG_DSN, pgdsn, fuzzworld or pgcanary).
#
# Exit codes: 0 every target passed; 1 at least one target failed; 2 usage error;
# 3 infrastructure error (PostgreSQL unreachable or killed, build failure, no DSN). An
# infrastructure error is never reported as a target failure and aborts the run.
#
# Bash 3.2 compatible (no associative arrays, no mapfile). Needs go and a reachable
# PostgreSQL role that may create databases or schemas (the CI service container's
# superuser, or a kpg role). Every step is logged to stdout; failing targets keep their
# full log under $OUT, passing logs are removed.
set -u
set -o pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
TARGETS_FILE="${PG_SEED_REPLAY_TARGETS:-$HERE/pg-seed-replay.targets}"
OUT="${OUT:-$ROOT/.scratch/pg-seed-replay}"
TARGET_TIMEOUT=60
BUDGET=600
ONLY=""
MODE=run
KPG_NAME=""
ALLOW_SKIP=0

# Every action (build, replay, kpg create/drop) is appended to $OUT/actions.log; the same
# lines scroll by on stdout as per-target results.
ACTIONS_LOG=""
klog_act() {
  [ -n "$ACTIONS_LOG" ] || return 0
  printf '%s pg-seed-replay: ACT %s%s\n' "$(date -u +%FT%TZ)" "$1" "${2:+ -> $2}" >> "$ACTIONS_LOG" 2>/dev/null
  return 0
}

usage() {
  sed -n '2,/^set -u/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

die_usage() {
  echo "pg-seed-replay: $1" >&2
  echo "run with --help for usage" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --list) MODE=list ;;
    --check-list) MODE=check ;;
    --only) [ $# -ge 2 ] || die_usage "--only needs a regex"; ONLY="$2"; shift ;;
    --kpg) [ $# -ge 2 ] || die_usage "--kpg needs a database name"; KPG_NAME="$2"; shift ;;
    --target-timeout) [ $# -ge 2 ] || die_usage "--target-timeout needs seconds"; TARGET_TIMEOUT="$2"; shift ;;
    --allow-skip) ALLOW_SKIP=1 ;;
    --budget) [ $# -ge 2 ] || die_usage "--budget needs seconds"; BUDGET="$2"; shift ;;
    *) die_usage "unknown argument: $1" ;;
  esac
  shift
done

case "$TARGET_TIMEOUT" in ''|*[!0-9]*) die_usage "--target-timeout must be a whole number of seconds" ;; esac
case "$BUDGET" in ''|*[!0-9]*) die_usage "--budget must be a whole number of seconds" ;; esac
if [ "$TARGET_TIMEOUT" -lt 1 ] || [ "$TARGET_TIMEOUT" -gt 60 ]; then
  die_usage "--target-timeout must be between 1 and 60 (replay is capped at 60 s per target)"
fi
[ -r "$TARGETS_FILE" ] || die_usage "target list not readable: $TARGETS_FILE"

# selected prints "<pkg> <Target>" lines of the target list that match --only.
selected() {
  local pkg tgt rest
  while IFS='|' read -r pkg tgt rest; do
    case "$pkg" in ''|'#'*) continue ;; esac
    if [ -n "$ONLY" ] && ! grep -Eq -- "$ONLY" <<<"$pkg $tgt"; then
      continue
    fi
    printf '%s %s\n' "$pkg" "$tgt"
  done < "$TARGETS_FILE"
}

if [ "$MODE" = list ]; then
  selected
  exit 0
fi

if [ "$MODE" = check ]; then
  # Every listed target must still exist as `func <Target>(` in a _test.go file of its package.
  bad=0
  n=0
  while read -r pkg tgt; do
    n=$((n + 1))
    if ! grep -qE "^func ${tgt}\(" "$ROOT/$pkg"/*_test.go 2>/dev/null; then
      echo "MISSING $pkg $tgt"
      bad=$((bad + 1))
    elif ! grep -qE 'KEYORIX_TEST_PG_DSN|pgdsn\.|fuzzworld\.|pgcanary\.' "$ROOT/$pkg"/*_test.go 2>/dev/null; then
      # Membership rule: the package's tests must reach PostgreSQL at all.
      echo "NOPGREF $pkg $tgt"
      bad=$((bad + 1))
    fi
  done <<EOF
$(selected)
EOF
  echo "pg-seed-replay: check-list: $n targets, $bad missing or without a PostgreSQL reference"
  [ "$bad" -eq 0 ] && exit 0
  exit 1
fi

command -v go >/dev/null 2>&1 || { echo "pg-seed-replay: go not found on PATH" >&2; exit 3; }

KPG_CREATED=""
if [ -z "${KEYORIX_TEST_PG_DSN:-}" ] && [ -n "$KPG_NAME" ]; then
  command -v kpg >/dev/null 2>&1 || { echo "pg-seed-replay: --kpg given but kpg is not on PATH" >&2; exit 3; }
  echo "pg-seed-replay: creating database $KPG_NAME through kpg"
  klog_act "kpg dsn" "$KPG_NAME"
  if ! KEYORIX_TEST_PG_DSN=$(kpg dsn "$KPG_NAME") || [ -z "$KEYORIX_TEST_PG_DSN" ]; then
    echo "pg-seed-replay: kpg dsn $KPG_NAME failed. In a sandboxed session kpg only works as a standalone command: run 'kpg dsn $KPG_NAME' yourself and export KEYORIX_TEST_PG_DSN" >&2
    exit 3
  fi
  KPG_CREATED="$KPG_NAME"
fi
if [ -z "${KEYORIX_TEST_PG_DSN:-}" ]; then
  echo "pg-seed-replay: KEYORIX_TEST_PG_DSN is not set (and no --kpg <db>). Without it every PG-capable target runs on SQLite only." >&2
  exit 3
fi
export KEYORIX_TEST_PG_DSN

# redact hides a password in a URL-form DSN in anything we print.
redact() {
  sed -E -e 's#(://[^:/@ ]*):[^@/ ]*@#\1:***@#g' -e 's#(password=)[^ ]*#\1***#g'
}

# DSN host and port for the liveness probe (URL form or key=value form).
PG_HOST=""
PG_PORT=""
parse_dsn() {
  local dsn="$KEYORIX_TEST_PG_DSN" hp
  case "$dsn" in
    postgres://*|postgresql://*)
      hp="${dsn#*://}"
      hp="${hp#*@}"
      hp="${hp%%[/?]*}"
      PG_HOST="${hp%%:*}"
      case "$hp" in *:*) PG_PORT="${hp##*:}" ;; *) PG_PORT=5432 ;; esac
      ;;
    *)
      PG_HOST=$(printf '%s\n' "$dsn" | tr ' ' '\n' | sed -n 's/^host=//p' | head -n 1)
      PG_PORT=$(printf '%s\n' "$dsn" | tr ' ' '\n' | sed -n 's/^port=//p' | head -n 1)
      [ -n "$PG_PORT" ] || PG_PORT=5432
      ;;
  esac
  [ -n "$PG_HOST" ] || PG_HOST=127.0.0.1
}
parse_dsn

# pg_up probes the TCP port (a Unix-socket host is probed as a path).
pg_up() {
  case "$PG_HOST" in
    /*) [ -S "$PG_HOST/.s.PGSQL.$PG_PORT" ] ;;
    *) (exec 3<>"/dev/tcp/$PG_HOST/$PG_PORT") 2>/dev/null ;;
  esac
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/pg-seed-replay.XXXXXX") || { echo "pg-seed-replay: cannot create a work dir" >&2; exit 3; }
mkdir -p "$OUT" || { echo "pg-seed-replay: cannot create $OUT" >&2; exit 3; }
TIMINGS="$OUT/timings.tsv"
: > "$TIMINGS"
ACTIONS_LOG="$OUT/actions.log"
: > "$ACTIONS_LOG"

# shellcheck disable=SC2329  # invoked through the EXIT trap
cleanup() {
  local f
  for f in "$WORK"/*.test; do [ -e "$f" ] && rm -f "$f"; done
  rmdir "$WORK" 2>/dev/null
  if [ -n "$KPG_CREATED" ]; then
    klog_act "kpg drop" "$KPG_CREATED"
    kpg drop "$KPG_CREATED" >/dev/null 2>&1 || echo "pg-seed-replay: could not drop kpg database $KPG_CREATED; drop it by hand" >&2
  fi
}
trap cleanup EXIT
trap 'echo "pg-seed-replay: interrupted" >&2; exit 130' INT TERM

if ! pg_up; then
  echo "pg-seed-replay: INFRA: PostgreSQL is not reachable at the DSN host and port ($PG_HOST:$PG_PORT). No target was run." >&2
  exit 3
fi

TOTAL=$(selected | wc -l | tr -d ' ')
if [ "$TOTAL" -eq 0 ]; then
  echo "pg-seed-replay: no target matches '${ONLY}'" >&2
  exit 2
fi
echo "pg-seed-replay: $TOTAL targets, replay only, at most ${TARGET_TIMEOUT}s per target, budget ${BUDGET}s, logs in ${OUT#"$ROOT"/}"
klog_act "replay start" "$TOTAL targets"

PASSED=0; FAILED=0; SKIPPED=0; SKIPPED_ALLOWED=0; INFRA=0; NOTRUN=0
START=$(date +%s)
CUR_PKG=""
CUR_BIN=""
CUR_BUILD_OK=0
ABORT=""

build_pkg() {
  local pkg="$1"
  CUR_PKG="$pkg"
  CUR_BIN="$WORK/$(printf '%s' "$pkg" | tr '/' '_').test"
  klog_act "go test -c" "$pkg"
  if (cd "$ROOT" && GOFLAGS="" go test -c -o "$CUR_BIN" "./$pkg") < /dev/null > "$OUT/build-$(printf '%s' "$pkg" | tr '/' '_').log" 2>&1; then
    CUR_BUILD_OK=1
  else
    CUR_BUILD_OK=0
  fi
}

# report prints one status line; extra lines (a few lines of the cause) follow indented.
report() {
  printf '%-7s %s %s%s\n' "$1" "$2" "$3" "${4:+ $4}"
}

while read -r pkg tgt; do
  if [ -n "$ABORT" ]; then
    report NOTRUN "$pkg" "$tgt" "($ABORT)"
    NOTRUN=$((NOTRUN + 1))
    continue
  fi
  now=$(date +%s)
  if [ $((now - START)) -ge "$BUDGET" ]; then
    report NOTRUN "$pkg" "$tgt" "(budget of ${BUDGET}s used up)"
    NOTRUN=$((NOTRUN + 1))
    continue
  fi
  if [ "$pkg" != "$CUR_PKG" ]; then
    build_pkg "$pkg"
  fi
  if [ "$CUR_BUILD_OK" -ne 1 ]; then
    report BUILD "$pkg" "$tgt"
    INFRA=$((INFRA + 1))
    continue
  fi
  if ! pg_up; then
    report INFRA "$pkg" "$tgt" "(PostgreSQL unreachable before the target started)"
    INFRA=$((INFRA + 1))
    ABORT="run aborted: PostgreSQL unreachable"
    continue
  fi

  log="$OUT/$(printf '%s_%s' "$pkg" "$tgt" | tr '/' '_').log"
  t0=$(date +%s)
  klog_act "replay" "$pkg $tgt"
  (cd "$ROOT/$pkg" && "$CUR_BIN" -test.run "^${tgt}\$" -test.v -test.count=1 -test.timeout "${TARGET_TIMEOUT}s") < /dev/null > "$log" 2>&1
  rc=$?
  t1=$(date +%s)
  printf '%s\t%s\t%s\t%s\n' "$pkg" "$tgt" "$((t1 - t0))" "$rc" >> "$TIMINGS"

  seeds=$(grep -cE "^[[:space:]]+--- PASS: ${tgt}/" "$log")
  skips=$(grep -cE "^[[:space:]]*--- SKIP: ${tgt}(/|[[:space:]])" "$log")

  if [ "$rc" -ne 0 ]; then
    if ! pg_up || grep -qE 'database system is (shutting down|in recovery mode|starting up)' "$log"; then
      report INFRA "$pkg" "$tgt" "(PostgreSQL went away during the target; not a target failure)"
      INFRA=$((INFRA + 1))
      ABORT="run aborted: PostgreSQL went away"
      continue
    fi
    if grep -q 'panic: test timed out' "$log"; then
      report TIMEOUT "$pkg" "$tgt" "(over ${TARGET_TIMEOUT}s)"
    else
      report FAIL "$pkg" "$tgt" "seeds=$seeds"
      grep -E -m 5 -- '^[[:space:]]*(--- FAIL|panic:|.*_test\.go:[0-9]+:)' "$log" | cut -c 1-200 | redact | sed 's/^/        /'
    fi
    FAILED=$((FAILED + 1))
    continue
  fi
  if grep -q 'KEYORIX_TEST_PG_DSN not set' "$log"; then
    report NOPG "$pkg" "$tgt" "(ran without PostgreSQL although the DSN is set)"
    FAILED=$((FAILED + 1))
    continue
  fi
  if grep -qE "^--- SKIP: ${tgt}( |\$)" "$log" || { [ "$seeds" -eq 0 ] && [ "$skips" -gt 0 ]; }; then
    reason=$(grep -m 1 -E '_test\.go:[0-9]+: ' "$log" | sed -E 's/^[[:space:]]*[^ ]+_test\.go:[0-9]+: //' | cut -c 1-160 | redact)
    report SKIP "$pkg" "$tgt" "(skipped on PostgreSQL: ${reason:-no reason logged})"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi
  if [ "$seeds" -eq 0 ]; then
    report EMPTY "$pkg" "$tgt" "(no seed replayed)"
    FAILED=$((FAILED + 1))
    continue
  fi
  report PASS "$pkg" "$tgt" "seeds=$seeds skipped=$skips"
  PASSED=$((PASSED + 1))
  rm -f "$log"
done <<EOF
$(selected)
EOF

SEEN=$((PASSED + FAILED + SKIPPED + INFRA + NOTRUN))
if [ "$SEEN" -ne "$TOTAL" ]; then
  echo "pg-seed-replay: INFRA: the run judged $SEEN of $TOTAL targets (the target loop ended early); no verdict" >&2
  exit 3
fi
echo "pg-seed-replay: $TOTAL targets: $PASSED passed, $FAILED failed, $SKIPPED skipped-only, $INFRA infrastructure errors, $NOTRUN not run"
klog_act "replay done" "passed=$PASSED failed=$FAILED skipped=$SKIPPED infra=$INFRA notrun=$NOTRUN"
if [ "$INFRA" -gt 0 ]; then
  echo "RESULT: INFRA-ERROR (exit 3): the run could not judge every target; see the INFRA/BUILD lines"
  exit 3
fi
if [ "$SKIPPED" -gt 0 ] && [ "$ALLOW_SKIP" -eq 1 ]; then
  echo "pg-seed-replay: $SKIPPED skipped-only target(s) NOT exercised on PostgreSQL (--allow-skip; a role without SUPERUSER cannot run them)"
  SKIPPED_ALLOWED=$SKIPPED
  SKIPPED=0
fi
if [ "$FAILED" -gt 0 ] || [ "$SKIPPED" -gt 0 ] || [ "$NOTRUN" -gt 0 ]; then
  echo "RESULT: FAIL (exit 1): logs of the failing targets are in ${OUT#"$ROOT"/}"
  exit 1
fi
if [ "$SKIPPED_ALLOWED" -gt 0 ]; then
  echo "RESULT: PASS (with $SKIPPED_ALLOWED skipped-only target(s) not exercised)"
else
  echo "RESULT: PASS"
fi
exit 0
