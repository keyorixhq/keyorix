#!/usr/bin/env bash
# scripts/start-server.sh: start a throwaway local Keyorix server (SQLite, plain HTTP, loopback only).
#
#   scripts/start-server.sh [--port N] [--dir DIR]
#
# Build the server first: `make build-server` (writes bin/keyorix-server), or point
# KEYORIX_SERVER_BIN at another build. The script:
#   1. refuses to run when the server binary is missing, or something already listens on the port;
#   2. creates a temp directory (or uses --dir) and, unless it already holds a keyorix.yaml, runs
#      `keyorix-server admin init --dev`, `admin encryption init` and `admin migrate` in it;
#   3. pins server.http.host to 127.0.0.1 and server.http.port to the chosen port;
#   4. starts the server in the background and waits for GET /health;
#   5. prints the URL, the log and pid files, and how to stop it.
#
# DEV-ONLY: `admin init --dev` writes a relaxed config (no TLS, no rate limit, unauthenticated
# /metrics). Never point real clients or real secrets at this server. For a server with the
# production defaults use `keyorix-server admin init` by hand (docs/SELF_HOSTING.md).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVER_BIN="${KEYORIX_SERVER_BIN:-$REPO_ROOT/bin/keyorix-server}"
PORT="${KEYORIX_START_PORT:-8080}"
WORK="${KEYORIX_START_DIR:-}"
HEALTH_WAIT_SECONDS="${KEYORIX_START_HEALTH_WAIT:-30}"

say()  { echo "start-server: $*"; }
fail() { echo "start-server: $*" >&2; exit 1; }

usage() {
  sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --port) [ $# -ge 2 ] || fail "--port needs a value"; PORT="$2"; shift 2 ;;
    --dir)  [ $# -ge 2 ] || fail "--dir needs a value"; WORK="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument '$1' (see --help)" ;;
  esac
done

case "$PORT" in
  ''|*[!0-9]*) fail "port '$PORT' is not a number" ;;
esac
{ [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } || fail "port $PORT is outside 1-65535"

# Refuse before creating anything: a missing binary must leave no directory behind.
if [ ! -f "$SERVER_BIN" ] || [ ! -x "$SERVER_BIN" ]; then
  fail "server binary not found or not executable: $SERVER_BIN
  Build it with:  make build-server   (writes $REPO_ROOT/bin/keyorix-server)
  or set KEYORIX_SERVER_BIN to an existing keyorix-server build. Nothing was started."
fi
command -v curl >/dev/null 2>&1 || fail "curl is required (health check); nothing was started"

# port_in_use: true when something accepts connections on 127.0.0.1:$PORT.
port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; }
if port_in_use; then
  fail "port $PORT on 127.0.0.1 is already in use. Stop that process or pick another port: scripts/start-server.sh --port <port>. Nothing was started."
fi

# Owner-only: the directory, the SQLite database and the keys created below inherit this umask.
umask 077

if [ -z "$WORK" ]; then
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/keyorix-start-server.XXXXXX")"
  say "created temp directory $WORK"
else
  mkdir -p "$WORK"
  say "using directory $WORK"
fi
WORK="$(cd "$WORK" && pwd)"
PID_FILE="$WORK/server.pid"
LOG_FILE="$WORK/server.log"
PASS_FILE="$WORK/master-passphrase"

if [ -s "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  fail "a server from this directory is already running (pid $(cat "$PID_FILE")). Stop it first: kill $(cat "$PID_FILE")"
fi

# The master passphrase is generated once per directory and kept 0600, so a restart with the
# same --dir can reopen the database.
if [ ! -s "$PASS_FILE" ]; then
  ( umask 077; printf 'keyorix-start-server-%s\n' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$PASS_FILE" )
fi
KEYORIX_MASTER_PASSWORD="$(cat "$PASS_FILE")"
export KEYORIX_MASTER_PASSWORD

run_step() { # run_step DESCRIPTION CMD...: quiet on success, full stderr+stdout on failure
  local what="$1" out rc=0; shift
  say "$what"
  out="$( cd "$WORK" && "$@" 2>&1 )" || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "$out" | while IFS= read -r line; do echo "  $line"; done >&2
    fail "'$what' failed (exit $rc); output above. The directory $WORK was left in place for inspection."
  fi
}

if [ -f "$WORK/keyorix.yaml" ]; then
  # An existing config is not re-pinned, so the health probe on $PORT would time out if the
  # config listens elsewhere: refuse with the real port instead.
  CFG_PORT="$(sed -n 's|^    port: "\([0-9][0-9]*\)"$|\1|p' "$WORK/keyorix.yaml" | head -n 1)"
  if [ -n "$CFG_PORT" ] && [ "$CFG_PORT" != "$PORT" ]; then
    fail "the existing $WORK/keyorix.yaml listens on port $CFG_PORT, not $PORT, and an existing config is not rewritten. Run: scripts/start-server.sh --dir '$WORK' --port $CFG_PORT. Nothing was started."
  fi
  say "keeping the existing $WORK/keyorix.yaml (skipping init)"
else
  run_step "initialising config and SQLite database (admin init --dev)" "$SERVER_BIN" admin init --dev --config keyorix.yaml
  run_step "generating encryption keys (admin encryption init)" "$SERVER_BIN" admin encryption init --config keyorix.yaml
  run_step "creating the schema (admin migrate)" "$SERVER_BIN" admin migrate --config keyorix.yaml

  # Pin loopback and the port. The two lines are in the config template as it is today; if a
  # template change moves them, fail here rather than start a server on the wrong address.
  sed -e 's|^    # host: "127\.0\.0\.1"$|    host: "127.0.0.1"|' \
      -e "s|^    port: \"8080\"\$|    port: \"$PORT\"|" \
      "$WORK/keyorix.yaml" > "$WORK/keyorix.yaml.new"
  if [ "$(grep -c '^    host: "127\.0\.0\.1"$' "$WORK/keyorix.yaml.new")" -ne 1 ] \
     || [ "$(grep -c "^    port: \"$PORT\"\$" "$WORK/keyorix.yaml.new")" -ne 1 ]; then
    rm -f "$WORK/keyorix.yaml.new"
    fail "could not set server.http.host/port in $WORK/keyorix.yaml: the generated config no longer has the expected lines. Fix the sed in scripts/start-server.sh. Nothing was started."
  fi
  chmod 600 "$WORK/keyorix.yaml.new"
  mv -f "$WORK/keyorix.yaml.new" "$WORK/keyorix.yaml"
  say "set server.http.host 127.0.0.1, port $PORT"
fi

say "starting $SERVER_BIN (log: $LOG_FILE)"
(
  cd "$WORK"
  export KEYORIX_CONFIG_PATH=keyorix.yaml
  nohup "$SERVER_BIN" >> "$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
)
PID="$(cat "$PID_FILE")"

URL="http://127.0.0.1:$PORT"
i=0
while [ "$i" -lt "$HEALTH_WAIT_SECONDS" ]; do
  if ! kill -0 "$PID" 2>/dev/null; then
    tail -n 20 "$LOG_FILE" >&2
    fail "the server (pid $PID) exited before it became healthy; log tail above, full log $LOG_FILE"
  fi
  if curl -fsS -o /dev/null --max-time 2 "$URL/health" 2>/dev/null; then
    say "server healthy at $URL (pid $PID)"
    echo
    echo "  URL:            $URL"
    echo "  config:         $WORK/keyorix.yaml"
    echo "  log:            $LOG_FILE"
    echo "  master secret:  $PASS_FILE (generated for this directory; a restart with --dir reads it)"
    echo "  stop it:        kill $PID"
    echo "  remove it all:  rm -r '$WORK'   (after stopping)"
    echo "  restart:        scripts/start-server.sh --dir '$WORK' --port $PORT"
    exit 0
  fi
  i=$((i + 1))
  if [ $((i % 5)) -eq 0 ]; then say "still waiting for $URL/health (${i}s of ${HEALTH_WAIT_SECONDS}s)"; fi
  sleep 1
done
tail -n 20 "$LOG_FILE" >&2
fail "the server (pid $PID) did not answer $URL/health within ${HEALTH_WAIT_SECONDS}s; log tail above. It is still running: stop it with kill $PID"
