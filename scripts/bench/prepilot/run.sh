#!/usr/bin/env bash
# run.sh: the pre-pilot measurement day for #3443 (PostgreSQL pool sizes) and
# the remaining SQLite lever of #3442 (fdatasync on the target disk).
# Protocol, arms, decision rule and expected duration: README.md next to this file.
#
# Usage (from a checkout of this repository, on the bench machine):
#   scripts/bench/prepilot/run.sh [OUT_DIR]          default OUT_DIR: ./prepilot-out
# Run it again with the same OUT_DIR after a break or a reboot: finished cells
# are kept and skipped, the plan and the generated credentials are reused.
#
# Needs: bash, curl, python3, taskset (util-linux), Go >= 1.21 (it fetches the
# toolchain go.mod asks for), and PostgreSQL by one of:
#   PG_MODE=apt     (default) apt-installs postgresql, needs sudo
#   PG_MODE=docker  runs postgres:16 in a container, needs docker
#   PG_MODE=none    only for QUESTIONS=sqlite
# No secret, token or account is needed: every credential (master password,
# admin password, bootstrap token, database password, machine token) is
# generated on this machine at the first run and kept in OUT_DIR/state (0700).
#
# Knobs (environment): QUESTIONS="pg sqlite"  REPS=5  WORKLOADS="read write mixed"
#   CLIENTS="10 50 200" (PG_CLIENTS / SQLITE_CLIENTS override per question)
#   MIXED_READ_PCT=80  WARMUP=10s  DURATION=40s  SECRETS=2000  SEED=1
#   ARMS="req10 native16" (subset; base and aa always run)
#   SERVER_CPUS / LOAD_CPUS / PG_CPUS (taskset lists; default: the load client
#   gets the last quarter of the cores, server and database share the rest)
#   PORT=18080 PG_PORT=15432 (docker mode)  SETUP_ONLY=1  NO_SUMMARY=1
set -euo pipefail

KIT="$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$KIT/../../.." && pwd)"
OUT="$(mkdir -p "${1:-./prepilot-out}" && cd "${1:-./prepilot-out}" && pwd)"
export QUESTIONS="${QUESTIONS:-pg sqlite}"
export REPS="${REPS:-5}" WORKLOADS="${WORKLOADS:-read write mixed}" SEED="${SEED:-1}"
export CLIENTS="${CLIENTS:-10 50 200}"
MIXED_READ_PCT="${MIXED_READ_PCT:-80}"
WARMUP="${WARMUP:-10s}" DURATION="${DURATION:-40s}" SECRETS="${SECRETS:-2000}"
PORT="${PORT:-18080}" PG_PORT="${PG_PORT:-15432}" PG_MODE="${PG_MODE:-apt}"
PG_CONTAINER="${PG_CONTAINER:-kxbench-prepilot-pg}"
BASE="http://127.0.0.1:$PORT"
mkdir -p "$OUT"/{bin,state,raw,logs,srv}
chmod 700 "$OUT/state"
RUNLOG="$OUT/logs/run.log"

log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$RUNLOG" >&2; }
die() { log "FATAL: $*"; exit 1; }

# ------------------------------------------------------------------ CPUs
NCPU=$(nproc)
if [ -z "${LOAD_CPUS:-}" ]; then
  if [ "$NCPU" -ge 4 ]; then
    nload=$(( NCPU / 4 ))
    LOAD_CPUS="$(( NCPU - nload ))-$(( NCPU - 1 ))"
    SERVER_CPUS="${SERVER_CPUS:-0-$(( NCPU - nload - 1 ))}"
  else
    LOAD_CPUS="0-$(( NCPU - 1 ))"
  fi
fi
SERVER_CPUS="${SERVER_CPUS:-0-$(( NCPU - 1 ))}"
PG_CPUS="${PG_CPUS:-$SERVER_CPUS}"

# ------------------------------------------------------------------ run record
record_env() {
  {
    echo "date_utc=$(date -u +%FT%TZ)"
    echo "repo_sha=${REPO_SHA:-$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)}"
    echo "repo_dirty=$(git -C "$REPO" status --porcelain 2>/dev/null | grep -c . || true)"
    echo "kernel=$(uname -r)"
    echo "cpus=$NCPU model=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
    echo "mem_kb=$(grep MemTotal /proc/meminfo | awk '{print $2}')"
    echo "fs_out=$(df -T "$OUT" | awk 'NR==2{print $2" "$1}')"
    echo "rotational=$(lsblk -dno NAME,ROTA 2>/dev/null | tr '\n' ' ')"
    echo "server_cpus=$SERVER_CPUS pg_cpus=$PG_CPUS load_cpus=$LOAD_CPUS"
    echo "questions=$QUESTIONS reps=$REPS workloads=$WORKLOADS clients=$CLIENTS mixed_read_pct=$MIXED_READ_PCT"
    echo "warmup=$WARMUP duration=$DURATION secrets=$SECRETS seed=$SEED pg_mode=$PG_MODE"
    echo "load_avg=$(cut -d' ' -f1-3 /proc/loadavg)"
  } >> "$OUT/logs/env.txt"
}

# ------------------------------------------------------------------ credentials
gen() { python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Kx-"+"".join(secrets.choice(a) for _ in range(40))+"-9a")'; }
if [ ! -f "$OUT/state/creds.env" ]; then
  umask 077
  {
    echo "KXB_MASTER_PASSWORD='$(gen)'"
    echo "KXB_ADMIN_PASSWORD='$(gen)'"
    echo "KXB_BOOTSTRAP_TOKEN='$(gen)'"
    echo "KXB_DB_PASSWORD='$(python3 -c 'import secrets; print(secrets.token_hex(24))')'"
  } > "$OUT/state/creds.env"
  umask 022
fi
# shellcheck disable=SC1091
. "$OUT/state/creds.env"
export KXB_ADMIN_PASSWORD KXB_BOOTSTRAP_TOKEN

# ------------------------------------------------------------------ build
build() {
  local sha; sha=${REPO_SHA:-$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo nogit)}
  if [ -x "$OUT/bin/keyorix-server" ] && [ "$(cat "$OUT/bin/.sha" 2>/dev/null)" = "$sha" ]; then
    return 0
  fi
  if [ -f "$OUT/bin/.sha" ] && ls "$OUT"/raw/*.json >/dev/null 2>&1; then
    die "binaries in $OUT were built from $(cat "$OUT/bin/.sha"), checkout is $sha; finish with the same checkout or use a new OUT_DIR"
  fi
  command -v go >/dev/null || die "go not found (apt-get install golang-go: any Go >= 1.21 fetches the toolchain go.mod pins)"
  log "building server and kxbench at $sha"
  (cd "$REPO" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" CGO_ENABLED=0 go build -trimpath -o "$OUT/bin/keyorix-server" ./server)
  (cd "$REPO" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" CGO_ENABLED=0 go build -trimpath -o "$OUT/bin/kxbench" ./scripts/bench/prepilot/kxbench)
  echo "$sha" > "$OUT/bin/.sha"
}

# ------------------------------------------------------------------ postgres
psql_admin() { # psql_admin SQL
  case "$PG_MODE" in
    apt) sudo -u postgres psql -v ON_ERROR_STOP=1 -qtAc "$1" ;;
    docker) docker exec -i "$PG_CONTAINER" psql -U postgres -v ON_ERROR_STOP=1 -qtAc "$1" ;;
  esac
}
pg_up() {
  case "$PG_MODE" in
    apt)
      if ! command -v pg_lsclusters >/dev/null; then
        log "installing postgresql (apt)"
        sudo apt-get update -qq
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql >/dev/null
      fi
      sudo systemctl start postgresql
      PG_HOST=127.0.0.1; PG_PORT_EFF=$(pg_lsclusters -h | awk 'NR==1{print $3}')
      ;;
    docker)
      if ! docker inspect "$PG_CONTAINER" >/dev/null 2>&1; then
        log "starting $PG_CONTAINER (postgres:16)"
        printf '%s' "$KXB_DB_PASSWORD" > "$OUT/state/pg_password"
        chmod 644 "$OUT/state/pg_password"   # read by the container's postgres user
        echo "POSTGRES_PASSWORD_FILE=/run/pgpass" > "$OUT/state/pg.env"
        docker run -d --name "$PG_CONTAINER" --restart unless-stopped \
          --cpuset-cpus "$PG_CPUS" -p "127.0.0.1:$PG_PORT:5432" \
          -v "$OUT/state/pg_password:/run/pgpass:ro" --env-file "$OUT/state/pg.env" \
          postgres:16 >/dev/null
      else
        docker start "$PG_CONTAINER" >/dev/null
      fi
      for _ in $(seq 1 60); do docker exec "$PG_CONTAINER" pg_isready -q -U postgres && break; sleep 1; done
      PG_HOST=127.0.0.1; PG_PORT_EFF=$PG_PORT
      ;;
    none) return 0 ;;
    *) die "PG_MODE must be apt, docker or none" ;;
  esac
  if [ ! -f "$OUT/state/pg.ready" ]; then
    log "creating role and database kxbench; applying the docs/PERFORMANCE.md production profile"
    psql_admin "DO \$\$BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='kxbench') THEN CREATE ROLE kxbench LOGIN PASSWORD '$KXB_DB_PASSWORD'; END IF; END\$\$;"
    [ "$(psql_admin "SELECT 1 FROM pg_database WHERE datname='kxbench'")" = 1 ] || psql_admin "CREATE DATABASE kxbench OWNER kxbench"
    # Durability settings stay at their defaults (fsync, synchronous_commit, full_page_writes on).
    for s in "shared_buffers='1GB'" "effective_cache_size='3GB'" "wal_buffers='16MB'" "wal_compression='lz4'" \
             "checkpoint_timeout='15min'" "max_wal_size='4GB'" "max_connections=200"; do
      psql_admin "ALTER SYSTEM SET ${s%%=*} = ${s#*=}"
    done
    case "$PG_MODE" in
      apt) sudo systemctl restart postgresql ;;
      docker) docker restart "$PG_CONTAINER" >/dev/null
              for _ in $(seq 1 60); do docker exec "$PG_CONTAINER" pg_isready -q -U postgres && break; sleep 1; done ;;
    esac
    touch "$OUT/state/pg.ready"
  fi
  if [ "$PG_MODE" = apt ]; then
    local pids; pids=$(pgrep -d, -x postgres || true)
    [ -n "$pids" ] && for p in ${pids//,/ }; do taskset -apc "$PG_CPUS" "$p" >/dev/null 2>&1 || true; done
  fi
}

# ------------------------------------------------------------------ server
write_config() { # write_config QUESTION ARM -> path
  local q="$1" arm="$2" dir="$OUT/srv/$1" cfg="$OUT/srv/$1/keyorix.$2.yaml"
  # The server creates neither the key directory nor the data directory (it
  # asks for `admin init` or a mode-0700 directory); absolute paths keep the
  # key lock independent of the working directory.
  mkdir -p "$dir"
  [ -d "$dir/keys" ] || mkdir -m 0700 "$dir/keys"
  [ -d "$dir/data" ] || mkdir -m 0700 "$dir/data"
  {
    echo "# generated by scripts/bench/prepilot/run.sh: question $q, arm $arm"
    echo "storage:"
    if [ "$q" = pg ]; then
      echo "  type: postgres"
      echo "  database:"
      echo "    host: $PG_HOST"
      echo "    port: $PG_PORT_EFF"
      echo "    name: kxbench"
      echo "    user: kxbench"
      echo "    ssl_mode: disable"
    else
      echo "  type: local"
      echo "  database:"
      echo "    path: $dir/data/keyorix.db"
    fi
    python3 "$KIT/plan.py" --arm "$q" "$arm"
    echo "  encryption:"
    echo "    enabled: true"
    echo "    dek_path: $dir/keys/dek.key"
    echo "    salt_path: $dir/keys/kek.salt"
    echo "server:"
    echo "  http:"
    echo "    enabled: true"
    echo "    host: 127.0.0.1"
    echo "    port: $PORT"
    echo "    ratelimit:"
    echo "      enabled: false"
    echo "security:"
    echo "  require_mfa: false"
    echo "locale:"
    echo "  language: en"
    echo "  fallback_language: en"
  } > "$cfg"
  echo "$cfg"
}

SERVER_PID=""
server_start() { # server_start QUESTION ARM CELL
  local cfg; cfg=$(write_config "$1" "$2")
  curl -s -o /dev/null "$BASE/health" && die "something already listens on port $PORT"
  (cd "$OUT/srv/$1" && KEYORIX_CONFIG_PATH="$cfg" KEYORIX_MASTER_PASSWORD="$KXB_MASTER_PASSWORD" \
     KEYORIX_DB_PASSWORD="$KXB_DB_PASSWORD" KEYORIX_BOOTSTRAP_TOKEN="$KXB_BOOTSTRAP_TOKEN" \
     exec taskset -c "$SERVER_CPUS" "$OUT/bin/keyorix-server") > "$OUT/logs/server.current.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 180); do
    if curl -sf -o /dev/null "$BASE/health"; then return 0; fi
    kill -0 "$SERVER_PID" 2>/dev/null || { cp "$OUT/logs/server.current.log" "$OUT/logs/server.fail.$3.log"; tail -20 "$OUT/logs/server.current.log" >&2; die "server exited at start ($1/$2), log logs/server.fail.$3.log"; }
    sleep 1
  done
  die "server not healthy after 180 s ($1/$2)"
}
server_stop() {
  [ -n "$SERVER_PID" ] || return 0
  kill -TERM "$SERVER_PID" 2>/dev/null || true
  for _ in $(seq 1 60); do kill -0 "$SERVER_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$SERVER_PID" 2>/dev/null; then log "server did not stop in 60 s, killing"; kill -KILL "$SERVER_PID" 2>/dev/null || true; fi
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
}
trap 'server_stop' EXIT
trap 'log "interrupted; rerun the same command to resume"; exit 130' INT TERM

bootstrap() { # bootstrap QUESTION
  [ -f "$OUT/state/$1.json" ] && return 0
  log "bootstrap $1: init, $SECRETS secrets, machine token"
  server_start "$1" base "boot-$1"
  "$OUT/bin/kxbench" bootstrap -base "$BASE" -state "$OUT/state/$1.json" -secrets "$SECRETS" 2>&1 | tee -a "$RUNLOG" >&2
  server_stop
  [ -f "$OUT/state/$1.json" ] || die "bootstrap $1 failed"
}

# ------------------------------------------------------------------ main
log "kit start: out=$OUT questions=[$QUESTIONS] cpus=$NCPU server=$SERVER_CPUS pg=$PG_CPUS load=$LOAD_CPUS"
record_env
build
case " $QUESTIONS " in *" pg "*) pg_up ;; esac
[ -f "$OUT/plan.tsv" ] || python3 "$KIT/plan.py" "$OUT/plan.tsv"
for q in $QUESTIONS; do bootstrap "$q"; done
[ -n "${SETUP_ONLY:-}" ] && { log "SETUP_ONLY: stopping after setup"; exit 0; }

total=$(( $(wc -l < "$OUT/plan.tsv") - 1 ))
t_start=$(date +%s); ran=0
while IFS=$'\t' read -r cell q arm wl clients rep; do
  [ "$cell" = cell ] && continue
  res="$OUT/raw/$cell-$q-$arm-$wl-c$clients-r$rep.json"
  [ -s "$res" ] && continue
  server_start "$q" "$arm" "$cell"
  if taskset -c "$LOAD_CPUS" "$OUT/bin/kxbench" load -state "$OUT/state/$q.json" -base "$BASE" \
       -workload "$wl" -read-pct "$MIXED_READ_PCT" -clients "$clients" -warmup "$WARMUP" -duration "$DURATION" \
       -label cell="$cell" -label question="$q" -label arm="$arm" -label rep="$rep" > "$res.tmp" 2>> "$RUNLOG"; then
    mv "$res.tmp" "$res"; rm -f "$res.failed"
  else
    log "cell $cell ($q $arm $wl c=$clients r$rep) failed; kept as $res.failed, will retry on the next run"
    mv "$res.tmp" "$res.failed"
    cp "$OUT/logs/server.current.log" "$OUT/logs/server.fail.$cell.log"
  fi
  server_stop
  ran=$(( ran + 1 ))
  done_n=$(find "$OUT/raw" -name '*.json' | wc -l)
  el=$(( $(date +%s) - t_start ))
  log "cell $cell $q/$arm $wl c=$clients r$rep: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("%.1f rps p99 %.1f ms err %d" % (d["throughput_rps"], d["p99_ms"], d["errors"]))' "$res" 2>/dev/null || echo failed) [$done_n/$total, eta $(( el / ran * (total - done_n) / 60 )) min]"
done < "$OUT/plan.tsv"

fails=$(find "$OUT/raw" -name '*.failed' | wc -l)
log "cells done: $(find "$OUT/raw" -name '*.json' | wc -l)/$total, failed files: $fails"
[ -n "${NO_SUMMARY:-}" ] || python3 "$KIT/summarize.py" "$OUT"
