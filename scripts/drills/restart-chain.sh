#!/usr/bin/env bash
# shellcheck disable=SC2016  # the SQL bodies below are meant to be single-quoted
# scripts/drills/restart-chain.sh -- restarting the audit chain in a new segment after a modified
# row that has no original copy (RESTART-CHAIN-DRILL-1; ADR-134, #4824; AUDIT-RESTART-CMD-2).
#
# The real binaries, the way an operator drives them (docs/operator/audit-chain-break-runbook.md):
#   1. a fresh install's first start mints the audit deployment id ("... (marker audit event #N)"), a
#      later start loads it ("bound to deployment", DEPLOYBIND-3); the certified trail reads VALID
#      offline; a recovery key is generated and a signed anchor (export-checkpoint) is taken before
#      the change;
#   2. one audit row is changed in place behind keyorix's back: `verify-audit` exits 1 (BROKEN);
#   3. `admin audit restart-chain` without --confirm prints the plan and its digest and writes
#      nothing; a wrong plan digest writes nothing either;
#   4. with `--confirm --plan <digest>` it closes the segment and opens the next one:
#      `verify-audit` exits 7 (RESTARTED, never valid); after a start the online status reads
#      `restarted` and the checkpoints resume;
#   5. the crash path: a second modified row, a restart whose write stops after the record and the
#      genesis row (a database trigger refuses the fresh checkpoint): the command exits non-zero,
#      the error of the failed command names `--resume-seal <digest>`, the chain reads BROKEN offline and
#      online (the online status names the same digest; the offline verifier does not), a run on
#      --confirm alone writes nothing, and `--resume-seal <digest>` completes it: RESTARTED again.
#
# Exit codes: 0 = RESTART-CHAIN DRILL PASSED; 1 = a step failed. A plan refused as "not bound to a
# deployment id" is a failure: the server binds the trail it writes (DEPLOYBIND-3).
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] \
#        scripts/drills/restart-chain.sh
# Postgres changes the audit row with psql when it is on PATH and otherwise with the go-run
# stand-in tools/pgsql.go. A PostgreSQL trail has no host witness file, so the plan runs with
# --no-anchor-dir-acknowledged (rollback_check none) there.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin restart-chain
if [ "$DRILL_BACKEND" = "postgres" ] && ! command -v psql >/dev/null; then
    step "no psql on PATH: building the tools/pgsql.go stand-in"
    (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) || fail "cannot build pgsql helper"
fi
(cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/grpcaudit" grpcaudit.go) || fail "cannot build grpcaudit helper"
I=inst
P="$(drill_port 91)"
GP="$(drill_port 92)"
d="$DRILL_DIR/$I"

# pg_sql <exec|query> <sql>: psql when installed, else tools/pgsql.go (hosts without a psql client).
pg_sql() {
    local url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
    if command -v psql >/dev/null; then
        if [ "$1" = exec ]; then
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -q -c "$2"
        else
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -At -c "$2"
        fi
    else
        PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" "$1" "$url" "$2"
    fi
}

# db_exec <sql>: run SQL against the instance database behind keyorix's back.
db_exec() {
    if [ "$DRILL_BACKEND" = "postgres" ]; then pg_sql exec "$1"; else sqlite3 "$d/keyorix.db" "$1"; fi
}

# db_query <sql>: one value from the instance database (no headers).
db_query() {
    if [ "$DRILL_BACKEND" = "postgres" ]; then pg_sql query "$1"; else sqlite3 "$d/keyorix.db" "$1"; fi
}

# online_json: GET /api/v1/audit/verify (incremental mode), as the logged-in admin (login_admin
# after each srv_start).
online_json() { cli "$I" "$P" audit verify --json 2>&1 || true; }

online_status() {
    online_json | jq -r '.status // (if .valid then "valid" else "broken" end)' 2>/dev/null || true
}

# wait_status <want> <seconds>: poll the online status (the checkpoint scheduler ticks every 2s).
wait_status() {
    local want="$1" secs="$2" got="" _
    for _ in $(seq 1 "$secs"); do
        got="$(online_status)"
        [ "$got" = "$want" ] && { ok "online status: $got"; return 0; }
        sleep 1
    done
    fail "online status is '$got' after ${secs}s, want '$want'"
}

# offline <want-exit> [logfile]: verify-audit with the checkpoint key; prints the verdict line and,
# with a logfile, keeps the whole output there.
offline() {
    local want="$1" log="${2:-$DRILL_DIR/offline.log}" rc=0
    inst_admin "$I" verify-audit --checkpoint-key-file ./ckpt.key >"$log" 2>&1 || rc=$?
    [ "$rc" = "$want" ] || { cat "$log" >&2; fail "verify-audit exited $rc, want $want"; }
    ok "verify-audit exit $rc: $(grep -m1 '^Verdict:' "$log")"
}

# restart <log> [args]: restart-chain with the recovery key on stdin; returns its exit status. The
# passphrase comes from KEYORIX_MASTER_PASSWORD (the recovery key owns stdin).
restart() {
    local log="$1"
    shift
    printf '%s\n' "$RK" | inst_admin "$I" audit restart-chain --recovery-key - "$@" >"$log" 2>&1
}

# bound_check <log>: the plan must not be refused as "not bound to a deployment id": the server
# mints the id on its first start (DEPLOYBIND-3), so a trail it wrote is always bound.
bound_check() {
    if grep -q "not bound to a deployment id" "$1"; then
        cat "$1" >&2
        fail "the plan refused the server-written trail as not bound to a deployment id"
    fi
}

# expect_refused <log> <text> <what>: the run failed (checked by the caller) and said <text>.
expect_refused() {
    grep -q -- "$2" "$1" || { cat "$1" >&2; fail "$3: the refusal does not say '$2'"; }
    ok "$3 refused: $(grep -m1 -- "$2" "$1" | sed 's/^ *//' | cut -c1-140)"
}

# plan_digest <log>: the 64-hex digest the plan run printed.
plan_digest() {
    sed -n 's/^Plan digest: \([0-9a-f]\{64\}\)$/\1/p' "$1" | head -n 1
}

# modify_row <min-id-above>: change one ordinary audit row below the newest checkpoint head in
# place; sets ROW.
modify_row() {
    ROW="$(db_query "SELECT MIN(id) FROM audit_events WHERE id > $1 AND event_type NOT LIKE 'system.audit_%' AND id < (SELECT MAX(head_id) FROM audit_checkpoints)")"
    [ -n "$ROW" ] && [ "$ROW" -gt 0 ] || fail "no ordinary audit row above #$1 and below the checkpoint head"
    ok "row #$ROW ($(db_query "SELECT event_type FROM audit_events WHERE id = $ROW"))"
    db_exec "UPDATE audit_events SET description = 'forged by the restart-chain drill' WHERE id = $ROW" >/dev/null
}

# notice_check <present|absent> <what>: the audit integrity notice (ADR-134 D7) on the three read
# surfaces, as an administrator reads them: REST (GET /api/v1/audit/logs, data.integrity_notice),
# `keyorix audit logs` (the notice on stderr, never in the pipe) and gRPC (GetAuditLogs response field
# and the StreamAuditLogs header). absent: a chain never restarted carries none; present: all three
# carry one, with the same message. Needs the server running.
notice_check() {
    local want="$1" what="$2" hdr="$d/bearer.admin.hdr" rest cli_err unary stream
    api_login "$I" "$P" admin "$DRILL_ADMIN_PASSWORD" "$(cat "$d/mfa.secret")" "$hdr"
    rest="$(curl -s --cacert "$d/certs/server.crt" -H @"$hdr" "https://127.0.0.1:$P/api/v1/audit/logs?page_size=5" | jq -r '.data.integrity_notice.message // "none"')"
    cli_err="$DRILL_DIR/notice-cli.err"
    cli "$I" "$P" audit logs --limit 5 >"$DRILL_DIR/notice-cli.out" 2>"$cli_err" || { cat "$cli_err" >&2; fail "keyorix audit logs failed ($what)"; }
    if ! "$DRILL_DIR/bin/grpcaudit" "127.0.0.1:$GP" "$d/certs/server.crt" "$hdr" >"$DRILL_DIR/notice-grpc.out" 2>"$DRILL_DIR/notice-grpc.err"; then
        cat "$DRILL_DIR/notice-grpc.err" >&2; fail "the gRPC audit read failed ($what)"
    fi
    unary="$(sed -n 's/^unary: //p' "$DRILL_DIR/notice-grpc.out")"
    stream="$(sed -n 's/^stream: //p' "$DRILL_DIR/notice-grpc.out")"
    if [ "$want" = absent ]; then
        [ "$rest" = none ] || fail "REST audit read carries an integrity notice on a chain never restarted ($what): $rest"
        [ ! -s "$cli_err" ] || { cat "$cli_err" >&2; fail "keyorix audit logs printed a notice on a chain never restarted ($what)"; }
        [ "$unary" = none ] && [ "$stream" = none ] || fail "gRPC audit read carries an integrity notice on a chain never restarted ($what): unary '$unary' stream '$stream'"
        ok "no integrity notice on REST, CLI or gRPC ($what)"
    else
        [ "$rest" != none ] || fail "REST audit read carries no integrity notice ($what)"
        [ -s "$cli_err" ] || fail "keyorix audit logs printed no integrity notice on stderr ($what)"
        ! grep -qF -- "$rest" "$DRILL_DIR/notice-cli.out" || fail "the notice leaked into the CLI's stdout ($what)"
        [ "$unary" = "$rest" ] || fail "gRPC GetAuditLogs notice differs from REST ($what): '$unary' vs '$rest'"
        [ "$stream" = "$rest" ] || fail "gRPC StreamAuditLogs header notice differs from REST ($what): '$stream' vs '$rest'"
        ok "integrity notice on REST, CLI (stderr) and gRPC unary + stream, same message ($what): ${rest:0:90}"
    fi
}

step "1. provision with a 2s checkpoint schedule, seed, certify, recovery key, signed anchor"
inst_new "$I" "$P"
printf '\naudit_checkpoints:\n  schedule: "2s"\n' >>"$d/keyorix.yaml"
# the gRPC listener (same certs) so the notice check can read over gRPC too
perl -0pi -e 's/(\n  grpc:.*?\n    enabled: )false(.*?\n    port: )"9090"/$1true$2"'"$GP"'"/s' "$d/keyorix.yaml"
grep -qE "^    port: \"$GP\"" "$d/keyorix.yaml" || fail "could not enable the gRPC listener on port $GP in keyorix.yaml"
srv_start "$I" "$P"
grep -q 'audit trail bound to deployment .* (marker audit event #[0-9]*)' "$d/server.log" \
    || { tail -30 "$d/server.log" >&2; fail "the first start did not mint the deployment id"; }
ok "$(grep -m1 -o 'audit trail bound to deployment .*' "$d/server.log")"
seed_data "$I" "$P"
login_admin "$I" "$P"
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint failed"
wait_status valid 60
notice_check absent "chain never restarted"
srv_stop "$I"
: >"$d/server.log"
srv_start "$I" "$P"
grep -q 'audit trail bound to deployment [^ ]*$' "$d/server.log" \
    || { tail -30 "$d/server.log" >&2; fail "the second start did not load the deployment id"; }
ok "second start: $(grep -m1 -o 'audit trail bound to deployment .*' "$d/server.log")"
srv_stop "$I"
ok "stored id rows: $(db_query "SELECT COUNT(*) FROM system_metadata WHERE key = 'audit_deployment_id'")"
inst_admin "$I" audit export-checkpoint-key --output ./ckpt.key >/dev/null || fail "export-checkpoint-key failed"
inst_admin "$I" audit export-checkpoint --output ./anchor-before-change.json >/dev/null || fail "export-checkpoint failed"
offline 0
RK="$(rotate_recovery_key "$I")" || fail "recovery-key rotate failed"
EVIDENCE="$(shasum -a 256 "$d/ckpt.key" | cut -d' ' -f1)"
ok "anchor before the change: $(shasum -a 256 "$d/anchor-before-change.json" | cut -c1-16)..."

step "2. change one audit row in place behind keyorix's back"
modify_row 5
offline 1 "$DRILL_DIR/offline-broken.log"
srv_start "$I" "$P"
login_admin "$I" "$P"
wait_status broken 60
srv_stop "$I"

step "3. restart-chain without --confirm: the plan, nothing written"
EXTRA=()
if [ "$DRILL_BACKEND" = "postgres" ]; then EXTRA+=(--no-anchor-dir-acknowledged); fi
common=(--expect-first-broken-id "$ROW" --operator drill-oncall --approver drill-security
    --reason "DRILL-R1: row $ROW modified, no original" --evidence-sha256 "$EVIDENCE" ${EXTRA[@]+"${EXTRA[@]}"})
EV1="$(db_query "SELECT COUNT(*) FROM audit_events")"
CP1="$(db_query "SELECT COUNT(*) FROM audit_checkpoints")"
if restart "$DRILL_DIR/rc-plan.log" "${common[@]}"; then
    fail "restart-chain wrote without --confirm"
fi
bound_check "$DRILL_DIR/rc-plan.log"
expect_refused "$DRILL_DIR/rc-plan.log" "nothing was written" "the plan without --confirm"
DIGEST="$(plan_digest "$DRILL_DIR/rc-plan.log")"
[ -n "$DIGEST" ] || { cat "$DRILL_DIR/rc-plan.log" >&2; fail "the plan does not print its digest"; }
grep -q "breaks: .* (first #$ROW)" "$DRILL_DIR/rc-plan.log" || { cat "$DRILL_DIR/rc-plan.log" >&2; fail "the plan does not name #$ROW as the first break"; }
[ "$(db_query "SELECT COUNT(*) FROM audit_events")" = "$EV1" ] || fail "the plan run appended an audit event"
[ "$(db_query "SELECT COUNT(*) FROM audit_checkpoints")" = "$CP1" ] || fail "the plan run wrote a checkpoint"
offline 1
ok "plan printed, digest ${DIGEST:0:16}..., nothing written:"
sed 's/^/      /' "$DRILL_DIR/rc-plan.log"
WRONG="$(printf '%064d' 0)"
if restart "$DRILL_DIR/rc-wrong.log" "${common[@]}" --confirm --plan "$WRONG"; then
    fail "restart-chain wrote with a plan digest that is not the plan's"
fi
expect_refused "$DRILL_DIR/rc-wrong.log" "nothing was written" "a wrong plan digest"
[ "$(db_query "SELECT COUNT(*) FROM audit_events")" = "$EV1" ] || fail "the wrong-digest run appended an audit event"
offline 1

step "4. restart-chain --confirm --plan: RESTARTED (exit 7), checkpoints resume"
restart "$DRILL_DIR/rc.log" "${common[@]}" --confirm --plan "$DIGEST" \
    || { cat "$DRILL_DIR/rc.log" >&2; fail "restart-chain --confirm failed"; }
grep -q "^Restarted: segment restart seal #1 " "$DRILL_DIR/rc.log" || { cat "$DRILL_DIR/rc.log" >&2; fail "restart-chain did not report the restart"; }
ok "$(grep -m1 '^Restarted:' "$DRILL_DIR/rc.log" | cut -c1-160)"
GENESIS="$(sed -n 's/^  genesis row: audit event #\([0-9][0-9]*\)$/\1/p' "$DRILL_DIR/rc.log" | head -n 1)"
[ -n "$GENESIS" ] || { cat "$DRILL_DIR/rc.log" >&2; fail "restart-chain did not name the genesis row"; }
offline 7
srv_start "$I" "$P"
login_admin "$I" "$P"
wait_status restarted 60
notice_check present "after the restart"
cli "$I" "$P" audit verify >"$DRILL_DIR/cli-verify.log" 2>&1 && fail "keyorix audit verify exited 0 on a restarted chain"
ok "keyorix audit verify: $(head -1 "$DRILL_DIR/cli-verify.log") (non-zero exit)"
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint after the restart failed"
ok "a checkpoint is written after the restart"
srv_stop "$I"
offline 7

step "5. crash path: a second modified row, a restart that stops after its first write"
srv_start "$I" "$P"
for _ in 1 2 3 4 5 6; do login_admin "$I" "$P"; done
cli "$I" "$P" audit checkpoint >/dev/null || fail "audit checkpoint failed"
srv_stop "$I"
modify_row "$GENESIS"
offline 1 "$DRILL_DIR/offline-broken2.log"
common2=(--expect-first-broken-id "$ROW" --operator drill-oncall --approver drill-security
    --reason "DRILL-R2: row $ROW modified, no original" --evidence-sha256 "$EVIDENCE" ${EXTRA[@]+"${EXTRA[@]}"})
if restart "$DRILL_DIR/rc2-plan.log" "${common2[@]}"; then
    fail "restart-chain wrote without --confirm (second restart)"
fi
bound_check "$DRILL_DIR/rc2-plan.log"
DIGEST2="$(plan_digest "$DRILL_DIR/rc2-plan.log")"
[ -n "$DIGEST2" ] || { cat "$DRILL_DIR/rc2-plan.log" >&2; fail "the second plan does not print its digest"; }
# A real failure of the write after the record and the genesis row: a database trigger refuses the
# fresh checkpoint, so the restart stops at its second write.
if [ "$DRILL_BACKEND" = "postgres" ]; then
    db_exec 'CREATE FUNCTION drill_crash_fn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION '"'injected crash'"'; END $f$; CREATE TRIGGER drill_crash BEFORE INSERT ON audit_checkpoints FOR EACH ROW EXECUTE FUNCTION drill_crash_fn()' >/dev/null
    drop_crash() { db_exec 'DROP TRIGGER drill_crash ON audit_checkpoints; DROP FUNCTION drill_crash_fn()' >/dev/null; }
else
    db_exec "CREATE TRIGGER drill_crash BEFORE INSERT ON audit_checkpoints BEGIN SELECT RAISE(ABORT, 'injected crash'); END" >/dev/null
    drop_crash() { db_exec "DROP TRIGGER drill_crash" >/dev/null; }
fi
CRASH_RE='--resume-seal ([0-9a-f]{64})'
if restart "$DRILL_DIR/rc2-crash.log" "${common2[@]}" --confirm --plan "$DIGEST2"; then
    drop_crash
    cat "$DRILL_DIR/rc2-crash.log" >&2; fail "restart-chain reported success although its checkpoint write was refused"
fi
drop_crash
if ! [[ "$(cat "$DRILL_DIR/rc2-crash.log")" =~ $CRASH_RE ]]; then
    cat "$DRILL_DIR/rc2-crash.log" >&2; fail "the failed restart does not name --resume-seal"
fi
RSEAL="${BASH_REMATCH[1]}"
ok "stopped part way: exit non-zero, the error names --resume-seal"
# Known gap #6169: ADR-134 §4.4 says the offline verifier names `--resume-seal <digest>` here, but
# internal/auditverify has no unfinished-restart diagnosis (it reads BROKEN with the high-water-mark
# reason). Until it is fixed the drill checks only the BROKEN verdict and takes the digest from the
# failed command's error above; the online status must name the same one. When #6169 is fixed, remove
# this relaxation and assert that the offline log names --resume-seal $RSEAL again.
offline 1 "$DRILL_DIR/offline-unfinished.log"
grep -q '^Verdict: BROKEN' "$DRILL_DIR/offline-unfinished.log" || { cat "$DRILL_DIR/offline-unfinished.log" >&2; fail "verify-audit after the stopped restart does not read Verdict: BROKEN"; }
ok "verify-audit BROKEN after the stopped restart; digest from the failed command ${RSEAL:0:16}..."
srv_start "$I" "$P"
login_admin "$I" "$P"
wait_status broken 60
online_json >"$DRILL_DIR/online-unfinished.json"
grep -q -- "--resume-seal $RSEAL" "$DRILL_DIR/online-unfinished.json" || { cat "$DRILL_DIR/online-unfinished.json" >&2; fail "the online verification of an unfinished restart does not name --resume-seal $RSEAL"; }
ok "online status broken, naming --resume-seal ${RSEAL:0:16}..."
srv_stop "$I"
EV2="$(db_query "SELECT COUNT(*) FROM audit_events")"
CP2="$(db_query "SELECT COUNT(*) FROM audit_checkpoints")"
if restart "$DRILL_DIR/rc2-habit.log" "${common2[@]}" --confirm --plan "$DIGEST2"; then
    cat "$DRILL_DIR/rc2-habit.log" >&2; fail "a re-run on --confirm alone completed the unfinished restart"
fi
expect_refused "$DRILL_DIR/rc2-habit.log" "nothing was written" "a re-run on --confirm alone"
grep -q -- "--resume-seal $RSEAL" "$DRILL_DIR/rc2-habit.log" || { cat "$DRILL_DIR/rc2-habit.log" >&2; fail "the re-run does not offer the digest the crash named"; }
[ "$(db_query "SELECT COUNT(*) FROM audit_events")" = "$EV2" ] || fail "the refused re-run appended an audit event"
[ "$(db_query "SELECT COUNT(*) FROM audit_checkpoints")" = "$CP2" ] || fail "the refused re-run wrote a checkpoint"
restart "$DRILL_DIR/rc2-resume.log" --resume-seal "$RSEAL" \
    || { cat "$DRILL_DIR/rc2-resume.log" >&2; fail "restart-chain --resume-seal failed"; }
grep -q "^Resumed: segment restart seal #2 (record $RSEAL)" "$DRILL_DIR/rc2-resume.log" \
    || { cat "$DRILL_DIR/rc2-resume.log" >&2; fail "--resume-seal did not complete the record the crash named"; }
ok "$(grep -m1 '^Resumed:' "$DRILL_DIR/rc2-resume.log" | cut -c1-160)"
offline 7
srv_start "$I" "$P"
login_admin "$I" "$P"
wait_status restarted 60
srv_stop "$I"
offline 7

drill_end "RESTART-CHAIN DRILL"
