#!/usr/bin/env bash
# run-real.sh -- runs the `vaultreal` access-mapping test against a throwaway NATIVE dev server
# (OpenBao or HashiCorp Vault binary, no Docker) and cleans up.
#
# What it does, in order:
#   1. finds the server binary (BAO_BIN, else VAULT_BIN, else `bao`, else `vault` on PATH);
#   2. refuses to go on if something already answers on the chosen loopback port: the test writes
#      policies, AppRole roles and mounts, so it must only ever talk to a server this script started;
#   3. starts `<binary> server -dev` on 127.0.0.1 with a random root token generated for this run
#      (handed to the server and to the test through the environment, never on an argv, never
#      written to a file, never printed);
#   4. runs `go -C migrate test -tags vaultreal -run TestVaultReal -count=1 -v ./internal/accessplan`
#      with KEYORIX_TEST_VAULT_ADDR / KEYORIX_TEST_VAULT_TOKEN set;
#   5. stops the server and removes its work directory, whatever the outcome.
#
# Exit status: 0 only when the test ran and passed. A skipped test (the run did not happen) and a
# test binary that never ran any TestVaultReal case are failures here, not passes.
#
# Usage:   BAO_BIN=/path/to/bao scripts/vault-migration-testbed/run-real.sh
# Env:     BAO_BIN | VAULT_BIN   server binary (see 1); VAULT_PORT  loopback port (default 18200);
#          KEEP_LOG=<file>       copy the test output (never the token) to <file> before cleanup.
# Not covered: HashiCorp Vault itself unless you pass its binary; the container flavour of the
# testbed (seed.sh + the e2e_containers tests) is separate and needs Docker.
#
# Self-test: scripts/vault-migration-testbed/run-real-selftest.sh (no server, no network, no go).
set -euo pipefail

RR_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

rr_log()  { printf '▶ %s\n' "$*" >&2; }
rr_note() { printf '  %s\n' "$*" >&2; }
rr_fail() { printf 'run-real: %s\n' "$*" >&2; }

# rr_token prints 32 hex characters from the kernel's random source.
rr_token() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }

# rr_server_answers <addr>: exit 0 when anything speaks HTTP on that address (any status).
rr_server_answers() { curl -s -m 2 -o /dev/null "$1/v1/sys/health"; }

# rr_find_binary prints the server binary to use, or nothing.
rr_find_binary() {
  local c
  for c in "${BAO_BIN:-}" "${VAULT_BIN:-}"; do
    if [[ -n "$c" ]]; then [[ -x "$c" ]] && printf '%s' "$c"; return 0; fi
  done
  for c in bao vault; do
    if command -v "$c" >/dev/null 2>&1; then command -v "$c"; return 0; fi
  done
  return 0
}

RR_SERVER_PID=""
RR_WORKDIR=""

rr_cleanup() {
  local rc=$?
  if [[ -n "$RR_SERVER_PID" ]]; then
    kill "$RR_SERVER_PID" 2>/dev/null || true
    wait "$RR_SERVER_PID" 2>/dev/null || true
    rr_note "stopped the dev server (pid ${RR_SERVER_PID})"
  fi
  if [[ -n "$RR_WORKDIR" ]]; then
    rm -rf "$RR_WORKDIR"
    rr_note "removed ${RR_WORKDIR}"
  fi
  return "$rc"
}

rr_main() {
  local bin port addr token version_line health tries i poll
  bin="$(rr_find_binary)"
  if [[ -z "$bin" ]]; then
    rr_fail "no server binary: set BAO_BIN (or VAULT_BIN) to an OpenBao/Vault binary, or put bao/vault on PATH."
    rr_fail "OpenBao releases: https://github.com/openbao/openbao/releases (unpack the darwin/linux tarball for your CPU)."
    return 2
  fi
  port="${VAULT_PORT:-18200}"
  addr="http://127.0.0.1:${port}"
  poll="${RR_POLL:-1}"
  tries="${RR_TRIES:-30}"

  if rr_server_answers "$addr"; then
    rr_fail "something already answers on ${addr}: refusing to run against a server this script did not start (the test writes policies, roles and mounts). Pick another VAULT_PORT or stop it."
    return 2
  fi

  umask 077
  RR_WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/kxrs-real.XXXXXX")"
  trap rr_cleanup EXIT
  token="$(rr_token)"

  version_line="$("$bin" version 2>/dev/null | sed -n 1p || true)"
  rr_log "starting a throwaway dev server: ${version_line:-$bin} on ${addr}"
  # HOME is the work dir so dev mode's ~/.vault-token is never written over the operator's own.
  (
    export BAO_DEV_ROOT_TOKEN_ID="$token" VAULT_DEV_ROOT_TOKEN_ID="$token"
    HOME="$RR_WORKDIR" exec "$bin" server -dev -dev-listen-address="127.0.0.1:${port}"
  ) >"${RR_WORKDIR}/server.log" 2>&1 &
  RR_SERVER_PID=$!

  health=""
  for ((i = 0; i < tries; i++)); do
    if ! kill -0 "$RR_SERVER_PID" 2>/dev/null; then
      rr_fail "the dev server exited before it became healthy; last log lines:"
      tail -n 15 "${RR_WORKDIR}/server.log" >&2 || true
      RR_SERVER_PID=""
      return 1
    fi
    if health="$(curl -sf -m 2 "${addr}/v1/sys/health" 2>/dev/null)"; then break; fi
    health=""
    sleep "$poll"
  done
  if [[ -z "$health" ]]; then
    rr_fail "the dev server did not become healthy on ${addr} within ${tries} polls; last log lines:"
    tail -n 15 "${RR_WORKDIR}/server.log" >&2 || true
    return 1
  fi
  rr_note "healthy, server version $(printf '%s' "$health" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')"

  rr_log "running the vaultreal test (go -C migrate test -tags vaultreal -run TestVaultReal)"
  local rc=0
  (
    cd "$RR_ROOT"
    export GOWORK=off KEYORIX_TEST_VAULT_ADDR="$addr" KEYORIX_TEST_VAULT_TOKEN="$token"
    go -C migrate test -tags vaultreal -run TestVaultReal -count=1 -v ./internal/accessplan
  ) >"${RR_WORKDIR}/test.out" 2>&1 || rc=$?

  # Show the verdict lines, not the whole plan listing; the full output goes to KEEP_LOG.
  grep -E '^(=== RUN|--- (PASS|FAIL|SKIP)|PASS|FAIL|ok |panic)|WIDER THAN VAULT|^[[:space:]]+realshape_vaultreal_test.go' "${RR_WORKDIR}/test.out" >&2 || true
  if [[ -n "${KEEP_LOG:-}" ]]; then
    cp "${RR_WORKDIR}/test.out" "$KEEP_LOG"
    rr_note "test output copied to ${KEEP_LOG}"
  fi

  if [[ "$rc" -ne 0 ]]; then
    rr_fail "the vaultreal test FAILED (go test exit ${rc}); see the lines above"
    return "$rc"
  fi
  if grep -q -- '--- SKIP' "${RR_WORKDIR}/test.out"; then
    rr_fail "the vaultreal test was SKIPPED, so nothing was checked (counts as a failure)"
    return 1
  fi
  if ! grep -q -- '--- PASS: TestVaultReal' "${RR_WORKDIR}/test.out"; then
    rr_fail "go test exited 0 but no '--- PASS: TestVaultReal...' line was printed, so nothing was checked (counts as a failure)"
    return 1
  fi
  rr_log "PASS: the vaultreal test passed against ${version_line:-$bin}"
}

# Run only when executed, so the self-test can source the functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  rr_main "$@"
fi
