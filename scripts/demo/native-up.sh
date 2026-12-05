#!/usr/bin/env bash
# scripts/demo/native-up.sh — the same calm demo as scripts/demo/up.sh, but on host
# binaries: no Docker. Builds the server, CLI and TOTP helper with `go build`, runs the
# server in the background against SQLite (default) or PostgreSQL, and seeds the org via
# scripts/demo/seed.sh (shared with up.sh).
#
#   scripts/demo/native-up.sh                 # SQLite, http://127.0.0.1:18490 (KEYORIX_DEMO_PORT, KEYORIX_DEMO_DIR to move it)
#   KEYORIX_DEMO_PG_DSN=<dsn> scripts/demo/native-up.sh   # PostgreSQL (the DSN is read
#                                              # from the environment, never argv)
#
# Flags:
#   --with-helpers   (default) also build, when missing, the helpers the scenarios need:
#                    bin/demo-dbexec, bin/keyorix-mcp, bin/demo-oidcissuer, bin/demo-fakevault,
#                    bin/keyorix-migrate. A helper that fails to build is reported and the
#                    demo carries on; only its scenario refuses to run.
#   --no-helpers     build only the server, CLI and TOTP helper.
#   --build-only     build the binaries, start nothing (exit 1 if a helper failed to build).
#   --tls            serve https like the container demo (scripts/demo/up.sh): the secure
#                    config with `admin init --certificates private-ca --root-key discard`
#                    (names: localhost, 127.0.0.1, ::1; loopback bind) instead of the DEV-ONLY
#                    cleartext one. The CA is exported to .demo-native/ca.pem and recorded as
#                    DEMO_CA_FILE in state.env; scripts verify against it, never with -k.
#                    SQLite only. An existing demo keeps the mode it was created with.
#
# Everything lives in .demo-native/ (gitignored): config, keys, SQLite file, server.log,
# cli-home, state.env (0600: demo logins + TOTP keys, read by scenario scripts). Idempotent:
# re-running with the demo already up and seeded just reprints it; with the server stopped
# but the data present it restarts the server without reseeding. native-down.sh [--wipe]
# stops it (and with --wipe deletes .demo-native/).
#
# Demo thresholds: the detector pass runs every 15 s (anomaly_alerts.schedule) so a
# triggered anomaly shows within about 20 s instead of up to an hour; loopback is a trusted
# proxy so scripts/demo/trigger-anomaly.sh can present a different client IP via
# X-Forwarded-For. Both are DEMO-ONLY settings written to the demo's own config file.
#
# Not covered here (pending e2e VM): the container image path (up.sh) and the Playwright UI walk.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

WITH_HELPERS=true BUILD_ONLY=false TLS=false
while [ $# -gt 0 ]; do
  case "$1" in
    --with-helpers) WITH_HELPERS=true; shift ;;
    --no-helpers) WITH_HELPERS=false; shift ;;
    --build-only) BUILD_ONLY=true; shift ;;
    --tls) TLS=true; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 1 ;;
  esac
done

PORT="${KEYORIX_DEMO_PORT:-18490}"
WORK="${KEYORIX_DEMO_DIR:-$REPO_ROOT/.demo-native}"
BIN="$REPO_ROOT/bin"
SERVER_BIN="$BIN/keyorix-server"
CLI_BIN="$BIN/keyorix"
TOTPGEN_BIN="$BIN/totpgen"
CLI_HOME="$WORK/cli-home"
STATE_ENV="$WORK/state.env"
DEMO_SERVER_LOG="$WORK/server.log"
CA_PEM="$WORK/ca.pem"
# An existing demo keeps the mode it was created with; --tls only chooses for a new one.
if [ -f "$WORK/keyorix.yaml" ]; then
  if grep -q '^    source: private-ca' "$WORK/keyorix.yaml"; then TLS=true; else TLS=false; fi
fi
if [ "$TLS" = true ]; then
  SERVER_URL="https://127.0.0.1:${PORT}"
else
  SERVER_URL="http://127.0.0.1:${PORT}"
fi
PID_FILE="$WORK/server.pid"

BOOTSTRAP_TOKEN_FILE="$WORK/bootstrap-token"   # generated per demo (openssl rand -hex 32), 0600
MASTER_PASSWORD="keyorix-demo-master-passphrase-2026"

CYAN='\033[0;36m'; BLUE='\033[0;34m'; GREEN='\033[0;32m'; NC='\033[0m'
step() { echo -e "${CYAN}==>${NC} $1"; }
info() { echo -e "${BLUE}  i${NC} $1"; }
ok()   { echo -e "${GREEN}  ok${NC} $1"; }

# shellcheck source=scripts/demo/lib.sh
. "$SCRIPT_DIR/lib.sh"
# shellcheck source=scripts/demo/seed.sh
. "$SCRIPT_DIR/seed.sh"

command -v python3 >/dev/null 2>&1 || { echo "python3 is required (JSON handling in scripts/demo/lib.sh)" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "go is required" >&2; exit 1; }

# export_ca: the server's private CA certificate (public; created at its first start) from
# the server's own database, a local read, so trusting it is not trust on first use.
export_ca() {
  ( cd "$WORK" && "$SERVER_BIN" admin tls status --ca-pem --config keyorix.yaml > "$CA_PEM.tmp" 2>/dev/null ) \
    && grep -q -- '-----BEGIN CERTIFICATE-----' "$CA_PEM.tmp" && ! grep -q 'PRIVATE KEY' "$CA_PEM.tmp" \
    && mv -f "$CA_PEM.tmp" "$CA_PEM" && demo_use_ca "$CA_PEM" || { rm -f "$CA_PEM.tmp"; return 1; }
}

healthy() {
  if [ "$TLS" = true ]; then
    [ "$DEMO_CA_FILE" = "$CA_PEM" ] || export_ca || return 1
  fi
  demo_curl -s -o /dev/null --max-time 3 "$SERVER_URL/health"
}

# This demo's own server: the pid file names a live process. A /health answer alone proves
# only that SOMETHING listens on the port (maybe another demo).
own_server_alive() { [ -s "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; }

# port_in_use: true when 127.0.0.1:$PORT cannot be bound (any listener, HTTP or not).
port_in_use() {
  ! python3 -c 'import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))' "$PORT" 2>/dev/null
}

# listener_pids: pids listening on $PORT; prints nothing when lsof is missing or sees none.
listener_pids() {
  command -v lsof >/dev/null 2>&1 || return 0
  lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null || true
}

# port_holder: one line naming what holds $PORT, for error messages.
port_holder() {
  local pids; pids="$(listener_pids | tr '\n' ' ')"
  if [ -n "${pids// /}" ]; then
    echo "pid(s) ${pids}(see: lsof -nP -iTCP:$PORT -sTCP:LISTEN)"
  else
    echo "a process lsof could not name (lsof missing or not permitted)"
  fi
}

port_busy_message() {
  echo "port $PORT on 127.0.0.1 is already in use, held by $(port_holder)." >&2
  echo "  Another demo is probably running there. Stop it (scripts/demo/native-down.sh, with its KEYORIX_DEMO_DIR) or start this one on a free port: KEYORIX_DEMO_PORT=<port> scripts/demo/native-up.sh" >&2
  echo "  Nothing was started and no demo state was changed." >&2
}

start_server() {
  # `;` not `&&` before the background job: `a && b &` backgrounds the whole list, and
  # $! would then be the subshell, not the server.
  ( cd "$WORK"
    export KEYORIX_MASTER_PASSWORD="$MASTER_PASSWORD" KEYORIX_BOOTSTRAP_TOKEN="$BOOTSTRAP_TOKEN" KEYORIX_CONFIG_PATH=keyorix.yaml
    nohup "$SERVER_BIN" >> "$DEMO_SERVER_LOG" 2>&1 &
    echo $! > "$PID_FILE" )
  local _ pid lp
  pid="$(cat "$PID_FILE")"
  for _ in $(seq 1 40); do
    if ! kill -0 "$pid" 2>/dev/null; then
      tail -20 "$DEMO_SERVER_LOG" >&2
      echo "the server (pid $pid) exited before it became healthy (log tail above); port $PORT is held by $(port_holder)" >&2
      return 1
    fi
    if healthy; then
      # Healthy is only ours when the listener on the port is our pid (a bind that failed
      # because another demo holds the port leaves that demo answering /health).
      lp="$(listener_pids)"
      if [ -z "$lp" ] || printf '%s\n' "$lp" | grep -qx "$pid"; then
        return 0
      fi
      if kill -0 "$pid" 2>/dev/null; then sleep 1; continue; fi
      port_busy_message
      return 1
    fi
    sleep 1
  done
  tail -20 "$DEMO_SERVER_LOG" >&2
  echo "server did not become healthy (log tail above)" >&2
  return 1
}

# Scenario helpers (scripts/demo/scenario-*.sh, scn-lib.sh): each one is built only when
# missing, from this checkout (delete bin/<name> to force a rebuild after a git pull).
#   bin/demo-dbexec        tamper / dynamic-credentials scenarios (PostgreSQL side)
#   bin/keyorix-mcp        scenario-mcp-readonly.sh
#   bin/demo-oidcissuer    scenario-oidc-federation.sh (stand-in CI issuer)
#   bin/demo-fakevault     scenario-vault-import.sh (stand-in Vault KV v2)
#   bin/keyorix-migrate    scenario-vault-import.sh (separate module: migrate/)
# Skip with --no-helpers; each scenario then prints its own "build first" line if one is missing.
build_helper() { # build_helper OUT_NAME WHAT PACKAGE [MODULE_DIR]
  local out="$BIN/$1" what="$2" pkg="$3" moddir="${4:-}"
  [ ! -x "$out" ] || return 0
  step "Building $what (bin/$1)"
  if [ -n "$moddir" ]; then
    ( cd "$moddir" && GOWORK=off go build -o "$out" "$pkg" ) || { echo "building bin/$1 failed (cd $moddir && GOWORK=off go build -o $out $pkg); the scenarios that need it will refuse to run, the rest of the demo is unaffected" >&2; return 1; }
  else
    go build -o "$out" "$pkg" || { echo "building bin/$1 failed (go build -o $out $pkg); the scenarios that need it will refuse to run, the rest of the demo is unaffected" >&2; return 1; }
  fi
}
build_helpers() {
  if [ "$WITH_HELPERS" != true ]; then
    info "Scenario helpers not built (--no-helpers)"
    return 0
  fi
  local rc=0
  build_helper demo-dbexec "the demo DB helper (tamper / dynamic-credentials scenarios)" ./scripts/demo/dbexec || rc=1
  build_helper keyorix-mcp "the MCP server (scenario: read-only agent)" ./cmd/keyorix-mcp || rc=1
  build_helper demo-oidcissuer "the stand-in CI OIDC issuer (scenario: federation)" ./scripts/demo/oidcissuer || rc=1
  build_helper demo-fakevault "the stand-in Vault (scenario: vault import)" ./scripts/demo/fakevault || rc=1
  build_helper keyorix-migrate "the migration tool (scenario: vault import)" . "$REPO_ROOT/migrate" || rc=1
  [ "$rc" -eq 0 ] || return 1
  return 0
}

# ── Idempotent re-run ──────────────────────────────────────────────────────
if [ -f "$STATE_ENV" ] && own_server_alive && healthy; then
  info "Demo already running and seeded — reprinting"
  mkdir -p "$BIN"
  build_helpers || true   # already reported on stderr; the running demo is unaffected
  # shellcheck disable=SC1090
  . "$STATE_ENV"; echo "URL: $DEMO_URL   (admin / $DEMO_ADMIN_PASSWORD; TOTP setup key in $WORK/admin-mfa)"
  exit 0
fi

# ── Port must be free: fail before building or touching any state ──────────
# Not our server (no live pid of ours) yet something holds the port: most likely another demo.
# Starting anyway would let its /health pass as ours and the seed would bootstrap against it.
if [ "$BUILD_ONLY" != true ] && ! own_server_alive && port_in_use; then
  port_busy_message
  exit 1
fi

# ── Build ──────────────────────────────────────────────────────────────────
mkdir -p "$BIN" "$WORK" "$CLI_HOME"
# The bootstrap token is never a fixed value: the server refuses a pinned one shorter than
# 32 characters. Generated once per demo, kept 0600, read from the file (never on argv).
if [ ! -s "$BOOTSTRAP_TOKEN_FILE" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to generate the bootstrap token" >&2; exit 1; }
  ( umask 077; openssl rand -hex 32 > "$BOOTSTRAP_TOKEN_FILE" )
fi
BOOTSTRAP_TOKEN="$(cat "$BOOTSTRAP_TOKEN_FILE")"
if [ ! -x "$SERVER_BIN" ]; then
  step "Building the server"
  go build -o "$SERVER_BIN" ./server
fi
if [ ! -x "$CLI_BIN" ]; then
  step "Building the CLI"
  ( cd cli && GOWORK=off go build -o "$CLI_BIN" . )
fi
if [ ! -x "$TOTPGEN_BIN" ]; then
  step "Building the TOTP helper (stands in for an authenticator app)"
  GOWORK=off go build -o "$TOTPGEN_BIN" ./scripts/totpgen/main.go
fi
HELPERS_OK=true
build_helpers || HELPERS_OK=false   # already reported on stderr; the demo itself does not need them
if [ "$BUILD_ONLY" = true ]; then
  [ "$HELPERS_OK" = true ] || exit 1
  ok "binaries are in $BIN (--build-only: nothing started)"
  exit 0
fi
[ "$HELPERS_OK" = true ] || info "continuing without the helpers that failed to build; the demo itself is unaffected"

# ── Resume: data present, server stopped ───────────────────────────────────
if [ -f "$STATE_ENV" ]; then
  step "Data present, server stopped — restarting it (no reseed)"
  start_server
  # shellcheck disable=SC1090
  . "$STATE_ENV"; echo "URL: $DEMO_URL   (admin / $DEMO_ADMIN_PASSWORD; TOTP setup key in $WORK/admin-mfa)"
  exit 0
fi

# ── Fresh: nothing half-seeded survives a failure ──────────────────────────
SEEDING=true
on_exit() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ "$SEEDING" = true ]; then
    echo "Demo setup failed (exit $rc); removing the unfinished state so the next run starts clean." >&2
    [ -f "$PID_FILE" ] && kill "$(cat "$PID_FILE")" 2>/dev/null || true
    rm -rf "$WORK"
  fi
}
trap on_exit EXIT

STORAGE_ARGS=()
INIT_ARGS=(--dev)
if [ "$TLS" = true ]; then
  [ -z "${KEYORIX_DEMO_PG_DSN:-}" ] || { echo "--tls is SQLite only for now; unset KEYORIX_DEMO_PG_DSN or drop --tls" >&2; exit 1; }
  INIT_ARGS=(--certificates private-ca --root-key discard)
  info "TLS: private-ca for localhost (the CA is created at the server's first start)"
fi
if [ -n "${KEYORIX_DEMO_PG_DSN:-}" ]; then
  STORAGE_ARGS=(--storage-type postgres)
  info "Storage: PostgreSQL (DSN from KEYORIX_DEMO_PG_DSN)"
else
  info "Storage: SQLite ($WORK/keyorix.db)"
fi

step "Initialising config, keys and schema in $WORK"
export KEYORIX_MASTER_PASSWORD="$MASTER_PASSWORD"
# For PostgreSQL the first init only writes the config and exits non-zero until the DSN is
# set (below); the second init then finishes the job.
init_rc=0
init_err="$( cd "$WORK" && "$SERVER_BIN" admin init "${INIT_ARGS[@]}" --config keyorix.yaml ${STORAGE_ARGS[@]+"${STORAGE_ARGS[@]}"} 2>&1 >/dev/null )" || init_rc=$?
if [ "$init_rc" -ne 0 ] && [ -z "${KEYORIX_DEMO_PG_DSN:-}" ]; then
  echo "admin init failed (exit $init_rc); its stderr:" >&2
  printf '%s\n' "$init_err" | sed 's/^/  /' >&2
  exit 1
fi
# DEMO-ONLY edits: port, loopback trusted proxy (X-Forwarded-For for trigger-anomaly.sh),
# the Postgres DSN when given, break-glass on, and a 15 s detection cadence.
KEYORIX_DEMO_PORT_E="$PORT" KEYORIX_DEMO_OIDC_PORT="${KEYORIX_DEMO_OIDC_PORT:-18520}" python3 - "$WORK/keyorix.yaml" <<'PY'
import os, re, sys
p = sys.argv[1]
s = open(p).read()
port = os.environ["KEYORIX_DEMO_PORT_E"]
s = s.replace('    port: "8080"\n', '    port: "%s"\n    trusted_proxies: ["127.0.0.1/32"]\n' % port, 1)
dsn = os.environ.get("KEYORIX_DEMO_PG_DSN", "")
if dsn:
    s = re.sub(r'^(\s*)# dsn: .*$', lambda m: '%sdsn: "%s"' % (m.group(1), dsn.replace('"', '\\"')), s, count=1, flags=re.M)
oidc_port = os.environ.get("KEYORIX_DEMO_OIDC_PORT", "18520")
s += """
break_glass:
  enabled: true
  emergency_role: project_developer
  default_ttl: 4h
  max_ttl: 24h
anomaly_alerts:
  enabled: true
  schedule: 15s
# DEMO-ONLY, for scripts/demo/scenario-oidc-federation.sh: trust the local stand-in CI issuer
# (scripts/demo/oidcissuer, loopback http is allowed for loopback hosts only).
oidc:
  enabled: true
  issuers:
    - name: demo-ci-platform
      issuer: http://127.0.0.1:%s
      jwks_uri: http://127.0.0.1:%s/jwks.json
      audiences: ["keyorix-demo"]
# DEMO-ONLY, for scripts/demo/scenario-dynamic-credentials.sh: sweep expired leases every 10 s
# and allow a database on this machine as the target. The target is a loopback PostgreSQL with
# no server certificate, which the TLS rule for dynamic-secret admin DSNs refuses by default.
dynamic_secrets:
  sweep_enabled: true
  sweep_interval: 10s
  insecure_allow_private_network_dynamic_secret_targets: true
  insecure_allow_plaintext_dynamic_secret_transport: true
""" % (oidc_port, oidc_port)
open(p, "w").write(s)
PY
chmod 600 "$WORK/keyorix.yaml"
if [ -n "${KEYORIX_DEMO_PG_DSN:-}" ]; then
  init_rc=0
  init_err="$( cd "$WORK" && "$SERVER_BIN" admin init --dev --config keyorix.yaml 2>&1 >/dev/null )" || init_rc=$?
  if [ "$init_rc" -ne 0 ]; then
    echo "admin init (postgres, second pass) failed (exit $init_rc); its stderr:" >&2
    printf '%s\n' "$init_err" | sed 's/^/  /' >&2
    exit 1
  fi
fi
( cd "$WORK" && "$SERVER_BIN" admin encryption init --config keyorix.yaml >/dev/null 2>&1 \
  && "$SERVER_BIN" admin migrate --config keyorix.yaml >/dev/null 2>&1 )
ok "initialised"

step "Starting the server on $SERVER_URL"
start_server
ok "server healthy (pid $(cat "$PID_FILE"), log $DEMO_SERVER_LOG)"

printf '%s' "$SERVER_URL" > "$WORK/server.url"
# Seeding is its own script (also usable by a kit that starts the server itself): it bootstraps
# the admin, enrols MFA, seeds the org, writes state.env and admin-mfa, and settles the detector.
KEYORIX_SERVER="$SERVER_URL" KEYORIX_DEMO_PORT="$PORT" "$SCRIPT_DIR/seed-demo.sh" "$WORK"
SEEDING=false

echo
echo "  Keyorix demo (native) is up: $SERVER_URL   [$([ -n "${KEYORIX_DEMO_PG_DSN:-}" ] && echo postgres || echo sqlite)]"
echo "  admin / Correct-Horse-Battery-2026  MFA is required: setup key + otpauth URI are in $WORK/admin-mfa (0600)"
if [ -t 1 ] && [ -s "$WORK/admin-mfa" ]; then
  # Interactive terminal only: show the setup key once so the presenter can type it in. Never
  # when stdout is a pipe or a log.
  sed -n 's/^setup_key=/  authenticator setup key: /p' "$WORK/admin-mfa"
fi
echo "  state for scripts: $STATE_ENV      stop: scripts/demo/native-down.sh [--wipe]"

# KEYORIX_DEMO_FOREGROUND=1: stay attached and stop the server when this script is stopped
# (Ctrl-C, or a harness that cannot signal a detached process later).
if [ "${KEYORIX_DEMO_FOREGROUND:-}" = "1" ]; then
  trap 'kill "$(cat "$PID_FILE")" 2>/dev/null || true' EXIT INT TERM
  while kill -0 "$(cat "$PID_FILE")" 2>/dev/null; do sleep 2; done
fi
