#!/usr/bin/env bash
# scripts/drills/restart-chain.sh -- restarting a broken audit chain in a new segment when the
# modified row has no original (ADR-134, #4824), on a trail the real server bound (DEPLOYBIND-3).
#
# The real binaries, the way an operator drives them (docs/operator/audit-chain-break-runbook.md §5):
#   1. a fresh install's first start mints the audit deployment id ("... (marker audit event #N)"), a later
#      start loads it ("bound to deployment"); the certified trail reads VALID offline;
#   2. one audit row is changed in place behind keyorix's back: offline reads BROKEN;
#   3. `admin audit restart-chain` without --confirm prints the plan and writes nothing (before the
#      binding it refused every server-written trail as "not bound to a deployment id");
#   4. --confirm --plan <digest> writes the restart: verify-audit reads RESTARTED, never VALID, and
#      after a start the server writes checkpoints again.
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] \
#        scripts/drills/restart-chain.sh
# On PostgreSQL there is no SQLite witness, so the plan runs with --no-anchor-dir-acknowledged.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin restart-chain
if [ "$DRILL_BACKEND" = "postgres" ] && ! command -v psql >/dev/null; then
    step "no psql on PATH: building the tools/pgsql.go stand-in"
    (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) || fail "cannot build pgsql helper"
fi
I=inst
P="$(drill_port 34)"
d="$DRILL_DIR/$I"

# db_sql <exec|query> <sql>: run SQL against the instance database behind keyorix's back.
db_sql() {
    if [ "$DRILL_BACKEND" = "postgres" ]; then
        local url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
        if command -v psql >/dev/null; then
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -qAt -c "$2"
        else
            PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" "$1" "$url" "$2"
        fi
    else
        sqlite3 "$d/keyorix.db" "$2"
    fi
}

# offline <want-exit>: verify-audit with the checkpoint key; prints the verdict line.
offline() {
    local want="$1" rc=0 out
    out="$(inst_admin "$I" verify-audit --checkpoint-key-file ./ckpt.key 2>&1)" || rc=$?
    [ "$rc" = "$want" ] || { echo "$out" >&2; fail "verify-audit exited $rc, want $want"; }
    ok "verify-audit exit $rc: $(grep -m1 '^Verdict:' <<<"$out")"
}

# restart <log> [args]: restart-chain with the recovery key on stdin; returns its exit status.
restart() {
    local log="$1"
    shift
    printf '%s\n' "$RK" | inst_admin "$I" audit restart-chain --recovery-key - "$@" >"$log" 2>&1
}

step "1. provision with a 2s checkpoint schedule; the first start mints the deployment id"
inst_new "$I" "$P"
printf '\naudit_checkpoints:\n  schedule: "2s"\n' >>"$d/keyorix.yaml"
srv_start "$I" "$P"
grep -q 'audit trail bound to deployment .* (marker audit event #[0-9]*)' "$d/server.log" \
    || { tail -30 "$d/server.log" >&2; fail "the first start did not mint the deployment id"; }
ok "$(grep -m1 -o 'audit trail bound to deployment .*' "$d/server.log")"
seed_data "$I" "$P"
login_admin "$I" "$P"
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint failed"
srv_stop "$I"
: >"$d/server.log"
srv_start "$I" "$P"
grep -q 'audit trail bound to deployment [^ ]*$' "$d/server.log" \
    || { tail -30 "$d/server.log" >&2; fail "the second start did not load the deployment id"; }
ok "second start: $(grep -m1 -o 'audit trail bound to deployment .*' "$d/server.log")"
srv_stop "$I"
ok "stored id rows: $(db_sql query "SELECT COUNT(*) FROM system_metadata WHERE key = 'audit_deployment_id'")"
inst_admin "$I" audit export-checkpoint-key --output ./ckpt.key >/dev/null || fail "export-checkpoint-key failed"
offline 0
RK="$(rotate_recovery_key "$I")" || fail "recovery-key rotate failed"

step "2. change one audit row in place behind keyorix's back"
ROW="$(db_sql query "SELECT MIN(id) FROM audit_events WHERE id > 5 AND event_type NOT LIKE 'system.audit_%' AND id < (SELECT MAX(head_id) FROM audit_checkpoints)")"
[ -n "$ROW" ] && [ "$ROW" -gt 0 ] || fail "no ordinary audit row below the checkpoint head"
ok "row #$ROW ($(db_sql query "SELECT event_type FROM audit_events WHERE id = $ROW"))"
db_sql exec "UPDATE audit_events SET description = 'forged by the restart-chain drill' WHERE id = $ROW" >/dev/null
offline 1

step "3. the plan without --confirm: printed, nothing written"
EVIDENCE="$(shasum -a 256 "$d/ckpt.key" | cut -d' ' -f1)"
common=(--expect-first-broken-id "$ROW" --operator drill-oncall --approver drill-security
    --reason "DRILL-RC1: row $ROW rewritten, no original" --evidence-sha256 "$EVIDENCE")
[ "$DRILL_BACKEND" = "postgres" ] && common+=(--no-anchor-dir-acknowledged)
if restart "$DRILL_DIR/rc-plan.log" "${common[@]}"; then
    fail "restart-chain wrote without --confirm"
fi
grep -q 'not bound to a deployment id' "$DRILL_DIR/rc-plan.log" && { cat "$DRILL_DIR/rc-plan.log" >&2; fail "the plan refused the server-written trail as not bound"; }
grep -q 're-run with --confirm --plan' "$DRILL_DIR/rc-plan.log" || { cat "$DRILL_DIR/rc-plan.log" >&2; fail "no plan printed"; }
PLAN="$(grep -o 're-run with --confirm --plan [0-9a-f]\{64\}' "$DRILL_DIR/rc-plan.log" | awk '{print $NF}')"
offline 1
ok "plan printed, nothing written:"
sed 's/^/      /' "$DRILL_DIR/rc-plan.log"

step "4. --confirm --plan: RESTARTED, never VALID; checkpoints resume"
restart "$DRILL_DIR/rc.log" "${common[@]}" --confirm --plan "$PLAN" \
    || { cat "$DRILL_DIR/rc.log" >&2; fail "restart-chain --confirm failed"; }
sed 's/^/      /' "$DRILL_DIR/rc.log"
rc=0
out="$(inst_admin "$I" verify-audit --checkpoint-key-file ./ckpt.key 2>&1)" || rc=$?
grep -qi '^Verdict:.*restarted' <<<"$out" || { echo "$out" >&2; fail "verify-audit after the restart does not read RESTARTED (exit $rc)"; }
ok "verify-audit exit $rc: $(grep -m1 '^Verdict:' <<<"$out")"
srv_start "$I" "$P"
login_admin "$I" "$P"
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint after the restart failed"
ok "a checkpoint is written after the restart"
srv_stop "$I"

drill_end "RESTART-CHAIN DRILL"
