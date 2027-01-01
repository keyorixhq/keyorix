#!/usr/bin/env bash
# scripts/drills/rolling-upgrade-native.sh -- the middle of a rolling upgrade on PostgreSQL, natively
# (ROLLING-UPGRADE-WALK-1, issue #6330).
#
# Two server processes on loopback share one EMPTY PostgreSQL database: replica A runs the previous
# release (N-1, DRILL_OLD_SERVER_BIN, the release docs/upgrading.d/ compares against: v0.97.0), replica
# B runs this checkout (N). Each has its own copy of one key set, as two pods with copies of one Secret.
#
#   setup  A provisions the install (init, encryption init, migrate), older audit history is appended
#          with A's own store (DRILL_OLD_SEED_BIN: v0.97.0's scripts/migrate/migratecheck; 30- and
#          10-day-old rows the purges in leg c remove), A boots, the admin enrols MFA, a project and a
#          secret are created and read through A. Then B starts on the same database with
#          audit.anchor_publication.dir set (its migrations run on open) while A keeps running.
#   a      the same secret read and written through both replicas, both directions
#   b      audit verify (full) through each replica after writes from each replica
#   c      #6330: an admin audit purge through B (anchor publication on: a v4p retention anchor),
#          then verify and checkpoint through A; then a purge through A and verify through B
#   d      a session and a PAT created on A used on B, and the reverse
#   e      A stopped: its binary is refused on the migrated database; A restarted on N: verify and
#          checkpoint through both, and whether leg c's state is repaired by it
#
# Every leg pins the HTTP status (and the verify verdict) this pair was observed to give. Where that
# differs from what docs/UPGRADING.md "Audit hash version 3" predicted (500 where it said 503; the
# old replica's verification blocking the new replica's checkpoints), the legs are cited by
# docs/upgrading.d/rolling-upgrade-from-v0-97-0-observed.md, so a change in behaviour fails here
# before the note goes stale. The first unexpected result stops the drill (exit 1). Output: failures
# and one summary line; DRILL_VERBOSE=1 prints every leg, DRILL_OBSERVE=1 prints every leg and never
# stops (to record what another pair of builds does; its exit status says nothing).
#
# Usage:
#   DRILL_PG_DSN_FILE=<file with the URL of an EMPTY database> \
#   DRILL_OLD_SERVER_BIN=<v0.97.0 keyorix-server> DRILL_OLD_SEED_BIN=<v0.97.0 migratecheck> \
#   [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/drills/rolling-upgrade-native.sh
# Build the old pair from the tag without touching the clone:
#   git archive v0.97.0 | tar -x -C tmp/v0970
#   (cd tmp/v0970 && go build -o ../kx-old ./server && go build -o ../mc-old scripts/migrate/migratecheck/main.go)
# SQLite: SKIP (one process per database; there is no second replica).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

[ "$DRILL_BACKEND" = "postgres" ] \
    || drill_skip_all sqlite "a rolling upgrade needs two replicas on one database (PostgreSQL); run with DRILL_BACKEND=postgres"
[ -n "${DRILL_PG_DSN_FILE:-}" ] || drill_skip_all postgres "DRILL_PG_DSN_FILE is not set (no EMPTY PostgreSQL database given)"
[ -x "${DRILL_OLD_SERVER_BIN:-}" ] || drill_skip_all postgres "DRILL_OLD_SERVER_BIN is not an executable N-1 server (see the usage lines)"
[ -x "${DRILL_OLD_SEED_BIN:-}" ] || drill_skip_all postgres "DRILL_OLD_SEED_BIN is not an executable N-1 migratecheck (see the usage lines)"

drill_begin rolling-upgrade >/dev/null
LOG="$DRILL_DIR/drill.log"
step() { echo "==> $*" >>"$LOG"; }
A=old B=new
PA="$(drill_port 0)" PB="$(drill_port 1)"
PASSED=0
OBSERVED=()
ANCHORS="$DRILL_DIR/anchors"
mkdir -p "$ANCHORS"

# leg <id> <what> <want-regex> <observed> [body-file]: PASS when <observed> matches <want-regex> whole.
leg() {
    local id="$1" what="$2" want="$3" got="$4" body="${5:-}"
    if [[ "$got" =~ ^($want)$ ]]; then
        PASSED=$((PASSED + 1))
        echo "PASS $id $what: $got" >>"$LOG"
        if [ "${DRILL_VERBOSE:-}${DRILL_OBSERVE:-}" != "" ]; then echo "PASS $id $what: $got"; fi
        return 0
    fi
    echo "FAIL $id $what: observed $got, want $want"
    [ -z "$body" ] || [ ! -s "$body" ] || echo "     body: $(head -c 600 "$body")"
    echo "FAIL $id $what: observed $got, want $want" >>"$LOG"
    if [ "${DRILL_OBSERVE:-}" = "1" ]; then OBSERVED+=("$id"); return 0; fi
    echo "rolling-upgrade-native: FAILED at leg $id after $PASSED passing checks (log: $LOG)"
    fail "leg $id: $what"
}

# req <inst> <port> <method> <path> <hdr-file> [json-body]: sets CODE; the body is in $RESP.
RESP="$DRILL_DIR/resp.json"
req() {
    local d="$DRILL_DIR/$1" args
    args=(-s -o "$RESP" -w '%{http_code}' --cacert "$d/certs/server.crt" -H @"$5" -X "$3")
    if [ -n "${6:-}" ]; then
        (umask 077 && printf '%s' "$6" >"$DRILL_DIR/req.json")
        args+=(-H 'Content-Type: application/json' --data-binary @"$DRILL_DIR/req.json")
    fi
    CODE="$(curl "${args[@]}" "https://127.0.0.1:$2$4")" || CODE=000
}

# verify <inst> <port> <hdr>: a full online verification; sets VERDICT to "<http>:<status>" and
# REASON. A 202 is a background job, polled until it ends.
verify() {
    local inst="$1" port="$2" hdr="$3" id state i
    req "$inst" "$port" GET "/api/v1/audit/verify?full=true" "$hdr"
    if [ "$CODE" = 202 ]; then
        id="$(jq -r '.data.job_id // empty' "$RESP")"
        for i in $(seq 1 120); do
            req "$inst" "$port" GET "/api/v1/audit/verify/jobs/$id" "$hdr"
            state="$(jq -r '.data.state // empty' "$RESP")"
            [ "$state" = running ] || break
            sleep 0.5
        done
        VERDICT="$CODE:$(jq -r '.data.result.status // .data.state // "none"' "$RESP")"
        REASON="$(jq -r '.data.result.reason // empty' "$RESP")"
    else
        VERDICT="$CODE:$(jq -r '.data.status // "none"' "$RESP")"
        REASON="$(jq -r '.data.reason // empty' "$RESP")"
    fi
    echo "    verify $inst: $VERDICT $REASON" >>"$LOG"
}

secret_value() { jq -r '.data.value // empty' "$RESP"; }

# pgq <sql>: one value from the shared database (the tools/pgsql.go stand-in; no psql needed).
pgq() {
    local url
    pg_parse "$DRILL_PG_DSN_FILE"
    url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
    [ -x "$DRILL_DIR/bin/pgsql" ] || (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) \
        || fail "cannot build the tools/pgsql.go stand-in"
    PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" query "$url" "$1" 2>>"$LOG" | tr -d '[:space:]'
}

# anchor_layout: the stored retention anchor as <tag>/<field count>, or "none". v4p has no tag of its
# own: it is twelve fields under "v4" (auditRetentionAnchorValueV4P in internal/core), so v4/12 is v4p.
anchor_layout() {
    pgq "SELECT coalesce((SELECT split_part(value, chr(31), 1) || '/' || array_length(string_to_array(value, chr(31)), 1) FROM system_metadata WHERE key = 'audit_retention_anchor'), 'none')"
}

# ---------------------------------------------------------------------------------------------------
step "A: provision the install with the N-1 binary $DRILL_OLD_SERVER_BIN"
NEW_SERVER_BIN="$DRILL_SERVER_BIN"
DRILL_SERVER_BIN="$DRILL_OLD_SERVER_BIN"
inst_new "$A" "$PA" >>"$LOG" 2>&1
# A keeps v0.97.0's checkpoint default (a tick at boot, then every 24h), so everything A records in
# the shared verification state below comes from a request the drill makes, not from a timer.

step "A: older audit history through the N-1 store (30 and 10 days old)"
# A purge removes only a prefix of the chain older than the cutoff, so the rows init wrote are
# re-dated to just before the 30-day-old ones (--restamp-head, as sqlite-to-pg-check.sh does).
HEAD_ROWS="$(pgq "SELECT count(*) FROM audit_events")"
[[ "$HEAD_ROWS" =~ ^[1-9][0-9]*$ ]] || fail "cannot count the audit rows init wrote (got '$HEAD_ROWS')"
inst_run "$A" env KEYORIX_CONFIG_PATH=./keyorix.yaml "$DRILL_OLD_SEED_BIN" seed-audit --config ./keyorix.yaml \
    --count 12 --age-days 30 --tag purge-by-new --restamp-head "$HEAD_ROWS" >>"$LOG" 2>&1 \
    || fail "seed-audit (30 days) with the N-1 store failed"
inst_run "$A" env KEYORIX_CONFIG_PATH=./keyorix.yaml "$DRILL_OLD_SEED_BIN" seed-audit --config ./keyorix.yaml \
    --count 12 --age-days 10 --tag purge-by-old >>"$LOG" 2>&1 || fail "seed-audit (10 days) with the N-1 store failed"

srv_start "$A" "$PA" "$DRILL_OLD_SERVER_BIN"
seed_admin() {
    local out
    KEYORIX_ADMIN_PASSWORD="$DRILL_ADMIN_PASSWORD" KEYORIX_BOOTSTRAP_TOKEN="$DRILL_BOOTSTRAP_TOKEN" \
        cli "$A" "$PA" system init --server "https://127.0.0.1:$PA" --admin-username admin \
        --admin-email admin@drill.local >>"$LOG" 2>&1 || fail "system init on A failed"
    cli "$A" "$PA" login --server "https://127.0.0.1:$PA" --username admin >>"$LOG" 2>&1 || fail "first login on A failed"
    out="$(cli "$A" "$PA" mfa enroll)" || fail "mfa enroll on A failed"
    SEED_MFA_SECRET="$(grep -E '^  [A-Z2-7]+$' <<<"$out" | tr -d '[:space:]')"
    [ -n "$SEED_MFA_SECRET" ] || fail "no MFA secret in the mfa enroll output"
    (umask 077 && printf '%s' "$SEED_MFA_SECRET" >"$DRILL_DIR/$A/mfa.secret")
    KEYORIX_MFA_CODE="$(totp_fresh "$SEED_MFA_SECRET")" cli "$A" "$PA" mfa activate >>"$LOG" 2>&1 || fail "mfa activate on A failed"
}
seed_admin
HA="$DRILL_DIR/$A/bearer.hdr"
api_login "$A" "$PA" admin "$DRILL_ADMIN_PASSWORD" "$SEED_MFA_SECRET" "$HA"

req "$A" "$PA" POST /api/v1/projects "$HA" '{"name":"rolling"}'
leg setup "project create through A (before the upgrade)" '20[01]' "$CODE" "$RESP"
PROJ="$(jq -r '.data.id' "$RESP")"
req "$A" "$PA" GET "/api/v1/projects/$PROJ/environments" "$HA"
ENVID="$(jq -r '.data.environments[0].id // empty' "$RESP")"
[ -n "$ENVID" ] || { head -c 400 "$RESP"; fail "no environment in the new project"; }
req "$A" "$PA" POST /api/v1/secrets "$HA" \
    "{\"name\":\"written-by-old\",\"value\":\"v1-old\",\"project_id\":$PROJ,\"environment_id\":$ENVID,\"type\":\"generic\"}"
leg setup "secret create through A (before the upgrade)" '20[01]' "$CODE" "$RESP"
S1="$(jq -r '.data.id' "$RESP")"
req "$A" "$PA" GET "/api/v1/secrets/$S1?include_value=true" "$HA"
leg setup "secret value read through A (before the upgrade)" 200 "$CODE" "$RESP"
req "$A" "$PA" POST /api/v1/auth/tokens "$HA" '{"name":"pat-from-old","expires_at":"2099-01-01T00:00:00Z"}'
leg setup "PAT create through A (before the upgrade)" '20[01]' "$CODE" "$RESP"
write_bearer "$DRILL_DIR/$A/pat.hdr" "$(jq -r '.data.token // empty' "$RESP")"
verify "$A" "$PA" "$HA"
leg setup "audit verify through A (before the upgrade)" '200:valid' "$VERDICT" "$RESP"

# ---------------------------------------------------------------------------------------------------
step "B: this checkout on the same database, A still running"
mkdir -p "$DRILL_DIR/$B/home"
cp -R "$DRILL_DIR/$A/keys" "$DRILL_DIR/$A/certs" "$DRILL_DIR/$A/secrets" "$DRILL_DIR/$B/"
sed -E "s/port: \"$PA\"/port: \"$PB\"/" "$DRILL_DIR/$A/keyorix.yaml" \
    | awk -v dir="$ANCHORS" '{ print } /^audit:[[:space:]]*$/ && !done { print "  anchor_publication:"; print "    dir: \"" dir "\""; done = 1 }' \
        >"$DRILL_DIR/$B/keyorix.yaml"
grep -q "^    dir: \"$ANCHORS\"" "$DRILL_DIR/$B/keyorix.yaml" || fail "B's config has no audit.anchor_publication.dir"
# B ticks every 3s (a full re-walk every 21s): leg e asks whether N's own scheduler repairs what A left.
printf '\naudit_checkpoints:\n  schedule: "3s"\n' >>"$DRILL_DIR/$B/keyorix.yaml"
cp "$DRILL_DIR/$A/mfa.secret" "$DRILL_DIR/$B/mfa.secret"
DRILL_SERVER_BIN="$NEW_SERVER_BIN"
srv_start "$B" "$PB" "$NEW_SERVER_BIN"
HB="$DRILL_DIR/$B/bearer.hdr"
api_login "$B" "$PB" admin "$DRILL_ADMIN_PASSWORD" "$SEED_MFA_SECRET" "$HB"

# ---------------------------------------------------------------------------------------------------
# a. Reads and writes of the same secret through both replicas. docs/UPGRADING.md "Audit hash
# version 3", v0.97.0 bullet, predicts HTTP 503 (audit_unavailable) for an N-1 change that writes its
# audit row in the same transaction and for a secret value read. v0.97.0 answers both with 500
# "Failed to record audit trail" (scripts/e2e/mixed_version_test.go asserts only a 5xx); it answers
# 503 audit_unavailable for the grant-shaped changes (the PAT create in leg d). The change rolls back.
step "a: the same secret through both replicas"
req "$B" "$PB" GET "/api/v1/secrets/$S1?include_value=true" "$HB"
leg a "N reads the value N-1 wrote" 200 "$CODE" "$RESP"
leg a "N reads the value N-1 wrote (value)" v1-old "$(secret_value)" "$RESP"
req "$B" "$PB" PUT "/api/v1/secrets/$S1" "$HB" '{"value":"v2-new"}'
leg a "N updates the secret N-1 wrote" 200 "$CODE" "$RESP"
req "$A" "$PA" GET "/api/v1/secrets/$S1" "$HA"
leg a "N-1 reads the metadata of the secret N changed" 200 "$CODE" "$RESP"
req "$A" "$PA" GET "/api/v1/secrets/$S1?include_value=true" "$HA"
leg a "N-1 value read (refused: its secret.read row has no hash_version)" '500:Failed to record audit trail' \
    "$CODE:$(jq -r '.message // empty' "$RESP")" "$RESP"
req "$A" "$PA" PUT "/api/v1/secrets/$S1" "$HA" '{"value":"v3-old"}'
leg a "N-1 secret update (refused and rolled back)" 500 "$CODE" "$RESP"
req "$A" "$PA" POST /api/v1/secrets "$HA" \
    "{\"name\":\"written-by-old-after\",\"value\":\"x\",\"project_id\":$PROJ,\"environment_id\":$ENVID,\"type\":\"generic\"}"
leg a "N-1 secret create (refused and rolled back)" 500 "$CODE" "$RESP"
leg a "the refused N-1 create left no row" 0 "$(pgq "SELECT count(*) FROM secret_nodes WHERE name = 'written-by-old-after'")"
req "$B" "$PB" GET "/api/v1/secrets/$S1?include_value=true" "$HB"
leg a "the refused N-1 update changed nothing (N reads v2-new)" v2-new "$(secret_value)" "$RESP"
req "$B" "$PB" POST /api/v1/secrets "$HB" \
    "{\"name\":\"written-by-new\",\"value\":\"n1\",\"project_id\":$PROJ,\"environment_id\":$ENVID,\"type\":\"generic\"}"
leg a "N secret create" '20[01]' "$CODE" "$RESP"
S2="$(jq -r '.data.id' "$RESP")"
req "$A" "$PA" GET "/api/v1/secrets/$S2" "$HA"
leg a "N-1 reads the metadata of a secret N created" 200 "$CODE" "$RESP"
req "$A" "$PA" GET "/api/v1/secrets?project_id=$PROJ" "$HA"
leg a "N-1 lists secrets" 200 "$CODE" "$RESP"

# ---------------------------------------------------------------------------------------------------
# b. The chain both replicas wrote. UPGRADING.md "Audit hash version 3": N reports VALID (no row
# without hash_version is stored); an older keyorix-auditverify reports a database holding version 3
# rows as BROKEN. The note says nothing of the N-1 SERVER's verification: it reads BROKEN ("event
# modified") from the first row N writes, purge or not, and it records that failure in the
# verification state all replicas share, so N refuses checkpoints (409) until a full verification on
# N clears it (FINDING, NEEDS COORDINATOR: "N-1 verification poisons N's checkpoints").
step "b: audit verify through each replica"
verify "$B" "$PB" "$HB"
leg b "audit verify through N after writes from both" '200:valid' "$VERDICT" "$RESP"
verify "$A" "$PA" "$HA"
leg b "audit verify through N-1 after writes from both (v3 rows: event modified)" '200:broken' "$VERDICT" "$RESP"
OBS_B_OLD="$VERDICT $REASON"
req "$B" "$PB" POST /api/v1/audit/checkpoint "$HB"
leg b "checkpoint through N after N-1's verify (FINDING: refused, the N-1 failure is shared)" 409 "$CODE" "$RESP"
OBS_B_NEW_CKPT="$CODE $(jq -r '.message // empty' "$RESP" | head -c 300)"
verify "$B" "$PB" "$HB"
leg b "audit verify through N clears the recorded failure" '200:valid' "$VERDICT" "$RESP"
req "$B" "$PB" POST /api/v1/audit/checkpoint "$HB"
leg b "checkpoint through N after N's full verify" '20[01]' "$CODE" "$RESP"
req "$A" "$PA" POST /api/v1/audit/checkpoint "$HA"
leg b "checkpoint through N-1 (its own full check reads v3 rows BROKEN)" 409 "$CODE" "$RESP"
OBS_B_OLD_CKPT="$CODE $(jq -r '.message // empty' "$RESP" | head -c 300)"
req "$B" "$PB" POST /api/v1/audit/checkpoint "$HB"
leg b "checkpoint through N after N-1's checkpoint attempt (FINDING: refused again)" 409 "$CODE" "$RESP"
verify "$B" "$PB" "$HB"
leg b "audit verify through N clears it again" '200:valid' "$VERDICT" "$RESP"

# ---------------------------------------------------------------------------------------------------
# c. #6330. docs/upgrading.d/audit-anchor-key-epoch-and-publication-fact.md, mixed-version item:
# N's purge with anchor publication on writes v4p; N-1 reads the chain BROKEN; N-1's own purge (a v2
# value) is refused by the layout trigger and rolls back whole.
step "c: the #6330 window"
req "$B" "$PB" POST /api/v1/admin/jobs/purge-audit-logs "$HB" '{"retention_days":20}'
leg c "purge through N (retention 20 days: the 30-day-old rows)" 200 "$CODE" "$RESP"
leg c "rows N's purge removed (init's rows and the 30-day-old ones)" "$((HEAD_ROWS + 12))" "$(jq -r '.data.deleted_count' "$RESP")" "$RESP"
leg c "retention anchor layout after N's purge (v4p: twelve fields under the v4 tag)" v4/12 "$(anchor_layout)"
verify "$B" "$PB" "$HB"
leg c "audit verify through N after its purge" '200:valid' "$VERDICT" "$RESP"
verify "$A" "$PA" "$HA"
leg c "audit verify through N-1 after N's purge (#6330: BROKEN)" '200:broken' "$VERDICT" "$RESP"
OBS_C_VERIFY="$VERDICT $REASON"
req "$A" "$PA" POST /api/v1/audit/checkpoint "$HA"
leg c "checkpoint through N-1 after N's purge (#6330: refused)" '409|5[0-9][0-9]' "$CODE" "$RESP"
OBS_C_CKPT="$CODE $(head -c 300 "$RESP")"
req "$A" "$PA" POST /api/v1/admin/jobs/purge-audit-logs "$HA" '{"retention_days":7}'
leg c "purge through N-1 over N's v4p anchor (refused by the layout trigger)" '5[0-9][0-9]' "$CODE" "$RESP"
OBS_C_OLDPURGE="$CODE $(head -c 300 "$RESP")"
leg c "retention anchor layout after N-1's purge attempt (still v4p)" v4/12 "$(anchor_layout)"
leg c "the 10-day-old rows are still there (N-1's purge rolled back whole)" 12 \
    "$(pgq "SELECT count(*) FROM audit_events WHERE description LIKE 'purge-by-old event %'")"
OBS_C_TRIGGER="$(grep -oE 'a Keyorix binary older than this database.s schema ran a retention purge[^"]*' "$DRILL_DIR/$A/server.log" | head -1 || true)"
verify "$B" "$PB" "$HB"
leg c "audit verify through N after N-1's purge attempt" '200:valid' "$VERDICT" "$RESP"
req "$B" "$PB" POST /api/v1/audit/checkpoint "$HB"
leg c "checkpoint through N after N-1's purge attempt" '20[01]' "$CODE" "$RESP"

# ---------------------------------------------------------------------------------------------------
# d. Sessions and PATs across replicas.
step "d: sessions and PATs across replicas"
HA2="$DRILL_DIR/$A/bearer2.hdr"
HB2="$DRILL_DIR/$B/bearer2.hdr"
api_login "$A" "$PA" admin "$DRILL_ADMIN_PASSWORD" "$SEED_MFA_SECRET" "$HA2"
req "$B" "$PB" GET "/api/v1/secrets/$S1" "$HA2"
leg d "a session created on N-1 authenticates on N" 200 "$CODE" "$RESP"
api_login "$B" "$PB" admin "$DRILL_ADMIN_PASSWORD" "$SEED_MFA_SECRET" "$HB2"
req "$A" "$PA" GET "/api/v1/secrets/$S1" "$HB2"
leg d "a session created on N authenticates on N-1" 200 "$CODE" "$RESP"
req "$A" "$PA" POST /api/v1/auth/tokens "$HA" '{"name":"pat-from-old","expires_at":"2099-01-01T00:00:00Z"}'
# N-1 cannot create a PAT at all (its pat.create row is refused; UPGRADING.md "Audit hash version 3":
# 503 audit_unavailable), so the PAT direction N-1 to N is the PAT created on A before B started.
leg d "PAT create on N-1 (refused: 503 audit_unavailable)" '503:audit_unavailable' \
    "$CODE:$(grep -o audit_unavailable "$RESP" | head -1 || true)" "$RESP"
OBS_D_OLD_PAT="$CODE $(head -c 200 "$RESP")"
req "$B" "$PB" GET "/api/v1/secrets/$S1" "$DRILL_DIR/$A/pat.hdr"
leg d "a PAT created on N-1 before the upgrade authenticates on N" 200 "$CODE" "$RESP"
req "$A" "$PA" GET "/api/v1/secrets/$S1" "$DRILL_DIR/$A/pat.hdr"
leg d "a PAT created on N-1 before the upgrade authenticates on N-1" 200 "$CODE" "$RESP"
req "$B" "$PB" POST /api/v1/auth/tokens "$HB" '{"name":"pat-from-new","expires_at":"2099-01-01T00:00:00Z"}'
leg d "PAT create on N" '20[01]' "$CODE" "$RESP"
write_bearer "$DRILL_DIR/$B/pat.hdr" "$(jq -r '.data.token // empty' "$RESP")"
req "$A" "$PA" GET "/api/v1/secrets/$S1" "$DRILL_DIR/$B/pat.hdr"
leg d "a PAT created on N authenticates on N-1" 200 "$CODE" "$RESP"
req "$B" "$PB" GET "/api/v1/secrets/$S1" "$DRILL_DIR/$B/pat.hdr"
leg d "a PAT created on N authenticates on N" 200 "$CODE" "$RESP"

# ---------------------------------------------------------------------------------------------------
# e. Finish the rollout: A's binary is refused on the migrated database (floor 16, UPGRADING.md
# "Audit segment restart"), A's instance restarts on N.
step "e: A stopped, restarted on N"
# The last thing N-1 does is a verification (it records BROKEN in the shared state, leg b); once it
# is gone, does N's own scheduler (3s ticks, a full re-walk every 21s) clear that without an
# operator's full verification? It does (the first walk: N's next checkpoint was already written), so
# the leg waits at most 60s for it and records how long it took; whether the very first request
# still sees 409 is a race with N's tick, so it is observed, not asserted.
verify "$A" "$PA" "$HA"
leg e "a last audit verify through N-1 (BROKEN)" '200:broken' "$VERDICT" "$RESP"
srv_stop "$A"
# A's restarts below rewrite server.log: keep what N-1 logged, and the lines the upgrade note quotes.
cp "$DRILL_DIR/$A/server.log" "$DRILL_DIR/$A/server-n-1.log"
OBS_E_OLDLOG="$(grep -cE 'refusing an audit row without hash_version' "$DRILL_DIR/$A/server-n-1.log" || true) hash_version refusals, $(grep -c 'SECURITY: failed to persist audit event' "$DRILL_DIR/$A/server-n-1.log" || true) lost-event lines; scheduler: $(grep -oE 'Audit-checkpoint scheduler [^(]*' "$DRILL_DIR/$A/server-n-1.log" | head -1 || true)"
waited=0
req "$B" "$PB" POST /api/v1/audit/checkpoint "$HB"
OBS_E_FIRST="$CODE"
while [ "$CODE" = 409 ] && [ "$waited" -lt 60 ]; do
    sleep 3
    waited=$((waited + 3))
    req "$B" "$PB" POST /api/v1/audit/checkpoint "$HB"
done
leg e "checkpoint through N once N-1 stopped, no operator verify (N's own scheduler clears the failure N-1 recorded)" \
    '20[01]' "$CODE" "$RESP"
OBS_E_SELF="first request $OBS_E_FIRST, written after ${waited}s"
srv_refused "$A" "$PA" "$DRILL_OLD_SERVER_BIN"
out="$(grep -oE 'minimum compatible schema epoch of [0-9]+' "$DRILL_DIR/$A/server.log" | head -1 || true)"
leg e "the N-1 binary is refused on restart (schema floor)" 'minimum compatible schema epoch of 16' "$out"
awk -v dir="$ANCHORS" '{ print } /^audit:[[:space:]]*$/ && !done { print "  anchor_publication:"; print "    dir: \"" dir "\""; done = 1 }' \
    "$DRILL_DIR/$A/keyorix.yaml" >"$DRILL_DIR/$A/keyorix.yaml.new"
mv "$DRILL_DIR/$A/keyorix.yaml.new" "$DRILL_DIR/$A/keyorix.yaml"
srv_start "$A" "$PA" "$NEW_SERVER_BIN"
api_login "$A" "$PA" admin "$DRILL_ADMIN_PASSWORD" "$SEED_MFA_SECRET" "$HA"
verify "$A" "$PA" "$HA"
leg e "audit verify through A on N" '200:valid' "$VERDICT" "$RESP"
verify "$B" "$PB" "$HB"
leg e "audit verify through B" '200:valid' "$VERDICT" "$RESP"
req "$A" "$PA" POST /api/v1/audit/checkpoint "$HA"
leg e "checkpoint through A on N" '20[01]' "$CODE" "$RESP"
req "$A" "$PA" GET "/api/v1/secrets/$S1?include_value=true" "$HA"
leg e "value read through A on N" v2-new "$(secret_value)" "$RESP"
req "$A" "$PA" POST /api/v1/admin/jobs/purge-audit-logs "$HA" '{"retention_days":7}'
leg e "purge through A on N (the 10-day-old rows N-1 could not purge)" 200 "$CODE" "$RESP"
leg e "rows A's purge on N removed" 12 "$(jq -r '.data.deleted_count' "$RESP")" "$RESP"
verify "$B" "$PB" "$HB"
leg e "audit verify through B after the second purge" '200:valid' "$VERDICT" "$RESP"
srv_stop "$A"
srv_stop "$B"
# Offline, with the checkpoint key: without it the two purges' retention gap reads INDETERMINATE.
inst_admin "$B" audit export-checkpoint-key --output ./checkpoint.key >>"$LOG" 2>&1 || fail "audit export-checkpoint-key failed on $B"
verify_audit "$B" --checkpoint-key-file ./checkpoint.key >>"$LOG"

{
    echo "observed: N-1 verify with v3 rows: $OBS_B_OLD"
    echo "observed: N-1 checkpoint with v3 rows: $OBS_B_OLD_CKPT"
    echo "observed: N-1 verify after N's purge: $OBS_C_VERIFY"
    echo "observed: N-1 checkpoint after N's purge: $OBS_C_CKPT"
    echo "observed: N-1 purge over v4p: $OBS_C_OLDPURGE"
    echo "observed: N-1 purge refusal in A's log: ${OBS_C_TRIGGER:-none}"
    echo "observed: N checkpoint after N-1's verify: $OBS_B_NEW_CKPT"
    echo "observed: N-1 PAT create: $OBS_D_OLD_PAT"
    echo "observed: N checkpoint once N-1 stopped: $OBS_E_SELF"
    echo "observed: N-1 server log: $OBS_E_OLDLOG"
} >>"$LOG"
if [ "${DRILL_OBSERVE:-}" = "1" ]; then
    grep '^observed:' "$LOG"
    [ "${#OBSERVED[@]}" -eq 0 ] || echo "rolling-upgrade-native: observe mode, ${#OBSERVED[@]} leg(s) differ: ${OBSERVED[*]}"
fi
DRILL_FAILED=0
echo "rolling-upgrade-native: $PASSED checks passed (N-1 $("$DRILL_OLD_SERVER_BIN" --version 2>/dev/null | head -1 || echo '?'), N $("$NEW_SERVER_BIN" --version 2>/dev/null | head -1 || echo '?'), $((SECONDS - DRILL_T0))s)"
