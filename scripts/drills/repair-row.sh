#!/usr/bin/env bash
# scripts/drills/repair-row.sh -- repairing an audit row modified after it was written
# (AUDIT-REPAIR-ROW-2, #4824; docs/adr-draft-audit-modified-row-repair.md option B).
#
# The real binaries, the way an operator drives them (docs/operator/audit-chain-break-runbook.md §3c):
#   1. a certified deployment reads VALID offline; a recovery key is generated and an
#      `admin backup` archive is taken (the copy that will hold the original row);
#   2. one audit row is changed in place behind keyorix's back: online and offline read BROKEN;
#   3. `admin audit accept-loss` refuses it as a modified row and points at repair-row;
#   4. `admin audit repair-row` refuses a backup taken after the change ("not the original
#      either"), one name for both people, a wrong recovery key, and writes nothing without
#      --confirm (the plan names the certified hash and says REPAIRED, never VALID);
#   5. with the pre-change archive and --confirm it restores the row: verify-audit exits 5
#      (REPAIRED); after a restart the online status reads repaired and checkpoints resume.
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] \
#        scripts/drills/repair-row.sh
# Postgres changes the audit row with psql when it is on PATH and otherwise with the go-run
# stand-in tools/pgsql.go.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin repair-row
if [ "$DRILL_BACKEND" = "postgres" ] && ! command -v psql >/dev/null; then
    step "no psql on PATH: building the tools/pgsql.go stand-in"
    (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) || fail "cannot build pgsql helper"
fi
I=inst
P="$(drill_port 33)"
d="$DRILL_DIR/$I"

# db_exec <sql>: run SQL against the instance database behind keyorix's back.
db_exec() {
    if [ "$DRILL_BACKEND" = "postgres" ]; then
        local url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
        if command -v psql >/dev/null; then
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -q -c "$1"
        else
            PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" exec "$url" "$1"
        fi
    else
        sqlite3 "$d/keyorix.db" "$1"
    fi
}

# db_query <sql>: one value from the instance database (no headers).
db_query() {
    if [ "$DRILL_BACKEND" = "postgres" ]; then
        local url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
        if command -v psql >/dev/null; then
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -At -c "$1"
        else
            PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" query "$url" "$1"
        fi
    else
        sqlite3 "$d/keyorix.db" "$1"
    fi
}

# online_status: the status field of GET /api/v1/audit/verify (incremental mode).
online_status() {
    cli "$I" "$P" audit verify --json 2>/dev/null | jq -r '.status // (if .valid then "valid" else "broken" end)'
}

# wait_status <want> <seconds>: poll the online status (the checkpoint scheduler ticks every 2s).
wait_status() {
    local want="$1" secs="$2" got="" _
    for _ in $(seq 1 "$secs"); do
        got="$(online_status || true)"
        [ "$got" = "$want" ] && { ok "online status: $got"; return 0; }
        sleep 1
    done
    fail "online status is '$got' after ${secs}s, want '$want'"
}

# offline <want-exit>: verify-audit with the checkpoint key; prints the verdict line.
offline() {
    local want="$1" rc=0 out
    out="$(inst_admin "$I" verify-audit --checkpoint-key-file ./ckpt.key 2>&1)" || rc=$?
    [ "$rc" = "$want" ] || { echo "$out" >&2; fail "verify-audit exited $rc, want $want"; }
    ok "verify-audit exit $rc: $(grep -m1 '^Verdict:' <<<"$out")"
}

# repair <log> <recovery-key> [args]: repair-row with the key on stdin; returns its exit status.
repair() {
    local log="$1" key="$2"
    shift 2
    printf '%s\n' "$key" | inst_admin "$I" audit repair-row --recovery-key - "$@" >"$log" 2>&1
}

# expect_refused <log> <text> <what>: the run failed (checked by the caller) and said <text>.
expect_refused() {
    grep -q -- "$2" "$1" || { cat "$1" >&2; fail "$3: the refusal does not say '$2'"; }
    ok "$3 refused: $(grep -m1 -- "$2" "$1" | sed 's/^ *//' | cut -c1-140)"
}

step "1. provision with a 2s checkpoint schedule, seed, certify, recovery key, backup"
inst_new "$I" "$P"
printf '\naudit_checkpoints:\n  schedule: "2s"\n' >>"$d/keyorix.yaml"
srv_start "$I" "$P"
seed_data "$I" "$P"
login_admin "$I" "$P"
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint failed"
wait_status valid 60
srv_stop "$I"
inst_admin "$I" audit export-checkpoint-key --output ./ckpt.key >/dev/null || fail "export-checkpoint-key failed"
offline 0
out="$(inst_admin "$I" recovery-key rotate 2>&1)" || { echo "$out" >&2; fail "recovery-key rotate failed"; }
RK="$(parse_recovery_key "$out")"
[ -n "$RK" ] || fail "no recovery key in 'recovery-key rotate' output"
inst_admin "$I" backup --output ./before.tar.gz >"$DRILL_DIR/backup-before.log" 2>&1 \
    || { cat "$DRILL_DIR/backup-before.log" >&2; fail "admin backup (before the change) failed"; }
ok "backup before the change: $(shasum -a 256 "$d/before.tar.gz" | cut -c1-16)..."

step "2. change one audit row in place behind keyorix's back"
# An ordinary event (system.audit_* control events are never repaired) the checkpoint certifies.
ROW="$(db_query "SELECT MIN(id) FROM audit_events WHERE id > 5 AND event_type NOT LIKE 'system.audit_%' AND id < (SELECT MAX(head_id) FROM audit_checkpoints)")"
[ -n "$ROW" ] && [ "$ROW" -gt 0 ] || fail "no ordinary audit row below the checkpoint head"
ok "row #$ROW ($(db_query "SELECT event_type FROM audit_events WHERE id = $ROW"))"
db_exec "UPDATE audit_events SET description = 'forged by the repair-row drill' WHERE id = $ROW" >/dev/null
offline 1
srv_start "$I" "$P"
login_admin "$I" "$P"
wait_status broken 60
srv_stop "$I"

step "3. accept-loss refuses a modified row and points at repair-row"
EVIDENCE="$(shasum -a 256 "$d/ckpt.key" | cut -d' ' -f1)"
if inst_admin "$I" audit accept-loss --first-broken-id "$ROW" --operator drill-oncall --reason "DRILL-R1" \
    --evidence-sha256 "$EVIDENCE" --confirm >"$DRILL_DIR/al.log" 2>&1; then
    fail "accept-loss sealed a modified row"
fi
expect_refused "$DRILL_DIR/al.log" "see admin audit repair-row" "accept-loss of a modified row"

step "4. repair-row refusals, then the plan without --confirm"
inst_admin "$I" backup --output ./after.tar.gz >"$DRILL_DIR/backup-after.log" 2>&1 \
    || { cat "$DRILL_DIR/backup-after.log" >&2; fail "admin backup (after the change) failed"; }
common=(--modified-id "$ROW" --operator drill-oncall --reason "DRILL-R1: row $ROW rewritten" --evidence-sha256 "$EVIDENCE")
if repair "$DRILL_DIR/rr-after.log" "$RK" "${common[@]}" --approver drill-security --original ./after.tar.gz --confirm; then
    fail "repair-row accepted a copy taken after the change"
fi
expect_refused "$DRILL_DIR/rr-after.log" "not the original either" "a copy taken after the change"
if repair "$DRILL_DIR/rr-same.log" "$RK" "${common[@]}" --approver DRILL-ONCALL --original ./before.tar.gz --confirm; then
    fail "repair-row accepted one name for both people"
fi
expect_refused "$DRILL_DIR/rr-same.log" "two different people" "one name for both people"
WRONG_RK="${RK%?}X"
[ "$WRONG_RK" != "$RK" ] || WRONG_RK="${RK%?}Y"
if repair "$DRILL_DIR/rr-key.log" "$WRONG_RK" "${common[@]}" --approver drill-security --original ./before.tar.gz --confirm; then
    fail "repair-row accepted a wrong recovery key"
fi
expect_refused "$DRILL_DIR/rr-key.log" "recovery key does not match" "a wrong recovery key"
if repair "$DRILL_DIR/rr-dry.log" "$RK" "${common[@]}" --approver drill-security --original ./before.tar.gz; then
    fail "repair-row wrote without --confirm"
fi
expect_refused "$DRILL_DIR/rr-dry.log" "nothing was written" "the plan without --confirm"
grep -q "audit event #$ROW: certified hash" "$DRILL_DIR/rr-dry.log" || { cat "$DRILL_DIR/rr-dry.log" >&2; fail "the plan does not name the certified hash"; }
grep -q "never VALID" "$DRILL_DIR/rr-dry.log" || { cat "$DRILL_DIR/rr-dry.log" >&2; fail "the plan does not say never VALID"; }
offline 1
ok "plan printed, nothing written:"
sed 's/^/      /' "$DRILL_DIR/rr-dry.log"

step "5. repair with the pre-change archive: REPAIRED (exit 5), checkpoints resume"
repair "$DRILL_DIR/rr.log" "$RK" "${common[@]}" --approver drill-security --original ./before.tar.gz --confirm \
    || { cat "$DRILL_DIR/rr.log" >&2; fail "repair-row --confirm failed"; }
grep -q "Repaired: seal #1" "$DRILL_DIR/rr.log" || { cat "$DRILL_DIR/rr.log" >&2; fail "repair-row did not report the seal"; }
ok "$(grep -m1 'Repaired:' "$DRILL_DIR/rr.log")"
offline 5
srv_start "$I" "$P"
login_admin "$I" "$P"
wait_status repaired 60
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint after the repair failed"
ok "a checkpoint is written after the repair"
srv_stop "$I"
offline 5

drill_end "REPAIR-ROW DRILL"
