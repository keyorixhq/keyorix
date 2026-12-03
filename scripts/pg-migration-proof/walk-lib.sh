#!/usr/bin/env bash
# scripts/pg-migration-proof/walk-lib.sh -- helpers shared by multireplica.sh and older-binary.sh,
# the PostgreSQL walks of docs/operations/pg-pilot-proof.md section 5. Sourced after
# scripts/drills/lib.sh; not run on its own.
#
# A walk is one job: the servers it starts are children of the script and are stopped by it, so run it
# under `spawn.sh --ttl` (a stop from another shell is refused in the sandboxed sessions).
# Every check is a `rec <id> <PASS|FAIL|FINDING|KNOWN> <text>` row. FINDING is a result the operator must
# know about that is tracked in an issue; KNOWN is one the runbooks already document. Neither fails the walk.
# shellcheck disable=SC2034,SC2016  # variables are read by the sourcing script and lib.sh

RESULTS=()
FAILS=0

# walk_pg_begin <name>: DSN from KEYORIX_TEST_PG_DSN only (copied into a 0600 file of the work area,
# lib.sh reads the URL from a file so the password is never on argv), the work area, the pgsql helper.
walk_pg_begin() {
    : "${KEYORIX_TEST_PG_DSN:?set KEYORIX_TEST_PG_DSN to the URL of an EMPTY PostgreSQL database}"
    DRILL_BACKEND=postgres
    mkdir -p "$DRILL_ROOT"
    DSN_FILE="$(mktemp "$DRILL_ROOT/dsn.XXXXXX")"
    (umask 077 && printf '%s' "$KEYORIX_TEST_PG_DSN" >"$DSN_FILE")
    trap 'rm -f "$DSN_FILE"' EXIT
    DRILL_PG_DSN_FILE="$DSN_FILE"
    drill_begin "$1"
    trap 'drill_cleanup; rm -f "$DSN_FILE"' EXIT
    (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) || fail "cannot build pgsql helper"
    pg_parse "$DRILL_PG_DSN_FILE"
}

# rec <id> <PASS|FAIL> <text>: one result row, kept for the summary.
rec() {
    local id="$1" res="$2"
    shift 2
    echo "RESULT $id $res: $*"
    RESULTS+=("$id $res")
    # FINDING / KNOWN: the product did not refuse, reported (an issue / a runbook paragraph names it); not a walk failure
    [ "$res" = PASS ] || [ "$res" = FINDING ] || [ "$res" = KNOWN ] || FAILS=$((FAILS + 1))
}

# first_line <file> <pattern>: the first log line matching the pattern, trimmed.
first_line() { grep -m1 -E "$2" "$1" | cut -c1-400 || true; }

q() { PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" query "postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable" "$1"; }
# snapshot: what must not change when a refused binary leaves the database alone.
snapshot() {
    q "SELECT 'system_metadata', count(*), md5(string_agg(key||'='||value, ',' ORDER BY key)) FROM system_metadata WHERE key NOT LIKE 'scheduler%'"
    q "SELECT 'audit_events', count(*), max(id), md5(string_agg(entry_hash, ',' ORDER BY id)) FROM audit_events"
    q "SELECT 'secret_nodes', count(*) FROM secret_nodes"
    q "SELECT 'secret_versions', count(*), md5(string_agg(id::text||encode(sha256(encrypted_value::bytea),'hex'), ',' ORDER BY id)) FROM secret_versions"
    q "SELECT 'users', count(*) FROM users"
}

# srv_try <name> <port> <bin>: start a server that is EXPECTED to refuse. Waits for it to exit (a
# refusal) or to become healthy (then stops it and returns 1). The server log is $d/try.log.
srv_try() {
    local name="$1" port="$2" bin="$3" d i pid
    d="$DRILL_DIR/$name"
    : >"$d/try.log"
    (
        cd "$d" || exit
        export KEYORIX_DB_PASSWORD="$PG_PASS"
        KEYORIX_CONFIG_PATH=./keyorix.yaml KEYORIX_BOOTSTRAP_TOKEN="$DRILL_BOOTSTRAP_TOKEN" \
            nohup "$bin" >>"$d/try.log" 2>&1 &
        echo $! >"$d/try.pid"
    )
    pid="$(cat "$d/try.pid")"
    DRILL_PIDS+=("$pid")
    for i in $(seq 1 240); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        if curl -fs --cacert "$d/certs/server.crt" "https://127.0.0.1:$port/health" >/dev/null 2>&1; then
            # a server that started is let finish its first audit-checkpoint tick (it runs at start and
            # writes the verification state), or the stop below cancels it half way: ${SRV_TRY_LINGER_FOR}
            # is a regex of the log line that tells it is done (at most 90 s)
            if [ -n "${SRV_TRY_LINGER_FOR:-}" ]; then
                for _ in $(seq 1 180); do grep -qE "$SRV_TRY_LINGER_FOR" "$d/try.log" && break; sleep 0.5; done
                sleep 2
            fi
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
            return 1
        fi
        sleep 0.5
    done
    kill "$pid" 2>/dev/null || true
    fail "$name: the server neither exited nor became healthy within 120 s"
}

# refused <id> <description> <pattern> <rc> <out-file>: a command that had to be refused.
refused() {
    local id="$1" desc="$2" pat="$3" rc="$4" out="$5"
    if [ "$rc" != 0 ] && grep -qE -- "$pat" "$out"; then
        rec "$id" PASS "$desc: exit $rc, $(first_line "$out" "$pat" | sed -E 's/^[0-9/: ]+//' | cut -c1-240)"
    else
        rec "$id" FAIL "$desc: exit $rc, wanted a refusal matching /$pat/: $(head -c 400 "$out")"
    fi
}

# walk_end <title>: the summary, then the lib.sh PASSED line when nothing failed.
walk_end() {
    echo ""
    echo "SUMMARY: ${#RESULTS[@]} step(s), $FAILS failed"
    printf '  %s\n' "${RESULTS[@]}"
    [ "$FAILS" = 0 ] || fail "$FAILS step(s) failed (see the RESULT lines above)"
    drill_end "$1"
}
