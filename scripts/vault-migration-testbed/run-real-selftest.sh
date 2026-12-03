#!/usr/bin/env bash
# run-real-selftest.sh -- self-test of run-real.sh (VAULT-REAL-RUN-DEC-1).
#
# No real server, no network, no go toolchain: it sources run-real.sh and stubs `curl` and `go`
# with shell functions; the "server binary" is a small script that records how it was started and
# then sleeps. Cases:
#   1. the root token is random per run and long enough;
#   2. the token reaches the server through the environment and is NOT on its argv;
#   3. a full run: the test gets the loopback address and the same token, a pass exits 0, and the
#      server is stopped and the work dir removed afterwards;
#   4. a skipped test is a failure (the run checked nothing);
#   5. an exit-0 test run that printed no PASS line is a failure;
#   6. a failing test exits non-zero and still cleans up;
#   7. a port that already answers is refused and no server is started;
#   8. no binary: exit 2 with the OpenBao download hint;
#   9. a server that dies at startup is reported with its log and cleaned up.
#
# Usage: scripts/vault-migration-testbed/run-real-selftest.sh  (exit 0 = all cases green; run by
# `go test ./scripts/vault-migration-testbed -run TestRunRealSelfTest`)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=run-real.sh
source "$HERE/run-real.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/kxrs-selftest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <status of the case> (0 = pass)
  if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}

# The stub server: records pid, argv and the token variable, then idles until killed.
STUB_BIN="$WORK/stub-bao"
cat >"$STUB_BIN" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "version" ]; then echo "OpenBao v0.0.0-selftest (stub)"; exit 0; fi
if [ -n "${STUB_DIE:-}" ]; then echo "stub: refusing to start" >&2; exit 3; fi
printf '%s\n' "$@" >"$STUB_DIR/server.argv"
printf '%s' "${BAO_DEV_ROOT_TOKEN_ID:-}" >"$STUB_DIR/server.token"
echo "$$" >"$STUB_DIR/server.pid"
exec sleep 120
EOF
chmod +x "$STUB_BIN"
export STUB_DIR="$WORK"

# Stubs for the commands run-real.sh calls. STUB_HEALTH_PRESTART=1 makes the port look taken.
curl() {
  case "$*" in
  *"/v1/sys/health"*)
    if [ -n "${STUB_HEALTH_PRESTART:-}" ] || [ -e "$STUB_DIR/server.pid" ]; then
      case "$*" in *-sf*) printf '{"initialized":true,"version":"0.0.0-selftest"}' ;; esac
      return 0
    fi
    return 7
    ;;
  *) echo "unexpected curl: $*" >&2; return 1 ;;
  esac
}
# shellcheck disable=SC2329  # called by rr_main
go() {
  # shellcheck disable=SC2031  # the variables are exported by the subshell this stub runs in
  printf '%s\n%s\n%s\n' "$KEYORIX_TEST_VAULT_ADDR" "$KEYORIX_TEST_VAULT_TOKEN" "$GOWORK" >"$STUB_DIR/go.env"
  printf '%s\n' "$*" >"$STUB_DIR/go.args"
  case "${STUB_GO:-pass}" in
  pass) echo "--- PASS: TestVaultReal_PlanApplyAuditEquivalence (0.01s)"; echo "PASS" ;;
  skip) echo "--- SKIP: TestVaultReal_PlanApplyAuditEquivalence (0.00s)"; echo "PASS" ;;
  silent) echo "PASS" ;;
  fail) echo "    realshape_vaultreal_test.go:1: case x: WIDER THAN VAULT: y"; echo "--- FAIL: TestVaultReal_PlanApplyAuditEquivalence (0.01s)"; return 1 ;;
  esac
}
export RR_POLL=0.05 RR_TRIES=20

# reset clears the stub's records between cases.
reset() { rm -f "$WORK"/server.pid "$WORK"/server.argv "$WORK"/server.token "$WORK"/go.env "$WORK"/go.args; mkdir -p "$WORK/tmp"; }
# run_case runs rr_main in a subshell (its EXIT trap fires there) with TMPDIR inside WORK; the
# combined output lands in $WORK/case.out and the exit status in $rc.
run_case() {
  reset
  rc=0
  (TMPDIR="$WORK/tmp" rr_main) >"$WORK/case.out" 2>&1 || rc=$?
}
# gone <pid-file> exits 0 when the recorded process no longer runs.
gone() { [ -s "$1" ] && ! kill -0 "$(cat "$1")" 2>/dev/null; }

# --- 1. token ------------------------------------------------------------------------------
t1="$(rr_token)"; t2="$(rr_token)"
rc=0
{ [ "${#t1}" -ge 32 ] && [ "$t1" != "$t2" ]; } || rc=1
check "rr_token is at least 32 characters and differs between runs" "$rc"

# --- 2 + 3. full passing run ----------------------------------------------------------------
export BAO_BIN="$STUB_BIN" VAULT_PORT=18299 STUB_GO=pass
run_case
rc2=0
[ "$rc" -eq 0 ] || { rc2=1; cat "$WORK/case.out"; }
check "a passing run exits 0 (exit $rc)" "$rc2"

rc2=0
tok="$(cat "$WORK/server.token")"
[ "${#tok}" -ge 32 ] || rc2=1
if grep -q -- "$tok" "$WORK/server.argv"; then rc2=1; fi
check "the server got the token through its environment, not its argv" "$rc2"

rc2=0
{ [ "$(sed -n 1p "$WORK/go.env")" = "http://127.0.0.1:18299" ] \
  && [ "$(sed -n 2p "$WORK/go.env")" = "$tok" ] \
  && [ "$(sed -n 3p "$WORK/go.env")" = "off" ]; } || rc2=1
check "the test run got the loopback address, the server's token and GOWORK=off" "$rc2"

rc2=0
grep -q -- '-C migrate test -tags vaultreal -run TestVaultReal -count=1 -v ./internal/accessplan' "$WORK/go.args" || rc2=1
check "the go test command line is the documented one" "$rc2"

rc2=0
if grep -q -- "$tok" "$WORK/case.out"; then rc2=1; fi
check "the token is never printed" "$rc2"

rc2=0
gone "$WORK/server.pid" || rc2=1
[ -z "$(ls -A "$WORK/tmp")" ] || rc2=1
check "the server is stopped and the work dir removed after a pass" "$rc2"

# --- 4. skip is a failure --------------------------------------------------------------------
STUB_GO=skip run_case
rc2=0; [ "$rc" -ne 0 ] || rc2=1
grep -q "SKIPPED" "$WORK/case.out" || rc2=1
check "a skipped test is reported as a failure (exit $rc)" "$rc2"

# --- 5. exit 0 without a PASS line ----------------------------------------------------------
STUB_GO=silent run_case
rc2=0; [ "$rc" -ne 0 ] || rc2=1
check "a run with no '--- PASS: TestVaultReal' line is a failure (exit $rc)" "$rc2"

# --- 6. failing test ------------------------------------------------------------------------
STUB_GO=fail run_case
rc2=0; [ "$rc" -ne 0 ] || rc2=1
grep -q "WIDER THAN VAULT" "$WORK/case.out" || rc2=1
gone "$WORK/server.pid" || rc2=1
[ -z "$(ls -A "$WORK/tmp")" ] || rc2=1
check "a failing test exits non-zero, shows the violation line and still cleans up (exit $rc)" "$rc2"

# --- 7. port already answering --------------------------------------------------------------
STUB_HEALTH_PRESTART=1 run_case
rc2=0; [ "$rc" -eq 2 ] || rc2=1
[ ! -e "$WORK/server.pid" ] || rc2=1
[ ! -e "$WORK/go.env" ] || rc2=1
check "a port that already answers is refused: no server started, no test run (exit $rc)" "$rc2"

# --- 8. no binary ---------------------------------------------------------------------------
rc2=0
(BAO_BIN="$WORK/does-not-exist" VAULT_BIN="" PATH="$WORK/emptybin" rr_main) >"$WORK/case.out" 2>&1 || rc2=$?
[ "$rc2" -eq 2 ] && grep -q "github.com/openbao/openbao/releases" "$WORK/case.out" && rc2=0 || rc2=1
check "no server binary: exit 2 with the OpenBao download hint" "$rc2"

# --- 9. server dies at startup ----------------------------------------------------------------
STUB_DIE=1 run_case
rc2=0; [ "$rc" -ne 0 ] || rc2=1
grep -q "exited before it became healthy" "$WORK/case.out" || rc2=1
grep -q "refusing to start" "$WORK/case.out" || rc2=1
[ -z "$(ls -A "$WORK/tmp")" ] || rc2=1
check "a server that dies at startup is reported with its log lines and cleaned up (exit $rc)" "$rc2"

[ "$FAILS" -eq 0 ] || { echo "run-real selftest: $FAILS case(s) failed"; exit 1; }
echo "run-real selftest: all cases green"
