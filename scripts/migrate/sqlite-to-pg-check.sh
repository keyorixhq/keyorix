#!/usr/bin/env bash
# scripts/migrate/sqlite-to-pg-check.sh -- verify the Standalone -> Server growth path
# (SQLite -> PostgreSQL) end to end with real binaries (MIGRATE-VERIFY-1).
#
# The supported path is `keyorix-server admin backup` on the SQLite instance and
# `keyorix-server admin restore` into a config that points at an EMPTY PostgreSQL
# database (docs/SELF_HOSTING.md "Moving from SQLite to Postgres"). There is no
# separate migration tool. This script drives exactly that, then proves the result:
#
#   1. seed a realistic SQLite instance: projects, secrets with several versions, a
#      soft-deleted and a suspended secret, a share, two users with MFA, a group, a
#      machine identity with tokens, a dynamic-secret config, break-glass history,
#      >= 10k audit events and a retention-purge anchor, signed audit checkpoints;
#   2. stop it, `admin backup`, `admin restore` into PostgreSQL;
#   3. compare every table (row count + checksum) between the SQLite source and the
#      PostgreSQL target; the only rows allowed to differ are the audit events the
#      backup and the restore themselves append (checked by name);
#   4. boot the server on PostgreSQL: the MFA admin logs in, every secret decrypts
#      with the same keys, the machine token and the share work, suspended and
#      deleted secrets behave as before, verify-audit is VALID (also against the
#      off-host checkpoint anchor taken before the move: no new genesis), the
#      retention anchor is byte-identical, the schema epoch is the binary's;
#   4b. the other direction, PostgreSQL -> SQLite: `admin backup` of the migrated PostgreSQL instance and
#      `admin restore` into an EMPTY SQLite config, with the same assertions as 2.-4. (tables equal,
#      chain VALID and anchored to the pre-migration checkpoint, retention anchor, keys, users, roles,
#      shares, MFA, break-glass history, dynamic secrets);
#   5. failure and rollback: `kill -9` an `admin restore` midway: no key file is
#      installed and no row committed, a re-run is refused until `admin restore
#      --recover` rolls it back, then --overwrite-existing or a recreated empty
#      database lets it complete, and the SQLite source file is untouched by restore.
#   6. refusals: non-empty target, wrong master password, a target holding other keys, and a
#      POPULATED target against plain and `--overwrite-existing` restores (rows and the sha256 of
#      every key file unchanged), then `--overwrite-existing` on an empty target completes.
#
# Usage (needs a PostgreSQL the script may fill: THREE databases, two of them EMPTY, URLs in
# files so the password never travels on a command line; the script takes no arguments and
# has no --help, it reads exactly these three variables and stops at once if one is unset):
#   MIGRATE_PG_DSN_FILE=a.txt MIGRATE_PG_DSN_FILE2=b.txt MIGRATE_PG_DSN_FILE3=c.txt \
#     [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/migrate/sqlite-to-pg-check.sh
#   MIGRATE_PG_DSN_FILE   A: EMPTY, target of the migration
#   MIGRATE_PG_DSN_FILE2  B: EMPTY, target of the restart-after-kill, refusal and overwrite legs
#   MIGRATE_PG_DSN_FILE3  C: any database (it need not be empty), a throwaway the
#                         dynamic-secret config points at
#   MIGRATE_AUDIT_EVENTS=10000   number of recent audit events to seed (>= 10000)
#   DRILL_KEEP=1                 keep the work area (see scripts/drills/lib.sh)
# --keep-credentials on every restore: this check compares every table's checksum and reuses the
# source's tokens, so it moves the data byte for byte (a restore ends the archive's credentials by default).
set -euo pipefail
# shellcheck disable=SC1091 # dynamic path (dirname of BASH_SOURCE); scripts/drills/lib.sh is linted on its own
source "$(dirname "${BASH_SOURCE[0]}")/../drills/lib.sh"

: "${MIGRATE_PG_DSN_FILE:?set MIGRATE_PG_DSN_FILE to a file holding the URL of an EMPTY PostgreSQL database}"
: "${MIGRATE_PG_DSN_FILE2:?set MIGRATE_PG_DSN_FILE2 to a file holding the URL of a second EMPTY database}"
: "${MIGRATE_PG_DSN_FILE3:?set MIGRATE_PG_DSN_FILE3 to a file holding the URL of any PostgreSQL database (dynamic-secret target)}"
MIGRATE_AUDIT_EVENTS="${MIGRATE_AUDIT_EVENTS:-10000}"
OLD_AUDIT_EVENTS=2000

DRILL_BACKEND=sqlite
drill_begin migrate-sqlite-to-pg
SRC=src
DST=dst
PSRC="$(drill_port 21)"
PDST="$(drill_port 22)"
EXT="$DRILL_DIR/external-media"
mkdir -p "$EXT"
MC="$DRILL_DIR/bin/migratecheck"
(cd "$DRILL_REPO_ROOT" && GOWORK=off go build -o "$MC" scripts/migrate/migratecheck/main.go) \
    || fail "migratecheck build failed"

# totp_fresh comes from scripts/drills/lib.sh, which keeps the last consumed code per secret (anti-replay
# is per account, and the migrated database carries the last-used step, so a login on the target inside
# the 30 s step of the last login on the source is correctly refused). This script used to carry its own
# per-secret copy because lib.sh once kept a single "last code"; selftest.sh guards against both.

# on_sqlite / on_pg: the lib helpers pick the backend from DRILL_BACKEND.
on_sqlite() { DRILL_BACKEND=sqlite; }
on_pg() { # <dsn-file>
    DRILL_BACKEND=postgres
    pg_parse "$1"
}

# mc <name> <args...>: run migratecheck in an instance dir with its config.
mc() {
    local name="$1"; shift
    inst_run "$name" env KEYORIX_CONFIG_PATH=./keyorix.yaml "$MC" "$1" --config ./keyorix.yaml "${@:2}"
}

# pg_target <name> <port> <dsn-file>: a fresh target instance: the SOURCE's config,
# certs and secrets (what an operator copies to the new host), NO keys, pointed at an
# empty PostgreSQL database. Sets PG_* for that database.
pg_target() {
    local name="$1" port="$2" dsnfile="$3" d="$DRILL_DIR/$1"
    mkdir -p "$d/home"
    cp "$DRILL_DIR/$SRC/keyorix.yaml" "$d/keyorix.yaml"
    cp -R "$DRILL_DIR/$SRC/certs" "$d/certs"
    cp -R "$DRILL_DIR/$SRC/secrets" "$d/secrets"
    pg_parse "$dsnfile"
    sed -i.bak -E \
        -e "s/port: \"$PSRC\"/port: \"$port\"/" \
        -e 's/^  type: sqlite.*/  type: postgres/' \
        -e "s|^    path: \"keyorix.db\"|    host: \"$PG_HOST\"\n    port: \"$PG_PORT\"\n    name: \"$PG_DB\"\n    user: \"$PG_USER\"\n    ssl_mode: disable|" \
        "$d/keyorix.yaml"
    rm -f "$d/keyorix.yaml.bak"
    grep -q 'type: postgres' "$d/keyorix.yaml" || fail "pg_target: config edit did not take ($name)"
}

# ============================================================================
# 1. seed
# ============================================================================
step "SQLite source: init + migrate"
on_sqlite
inst_new "$SRC" "$PSRC"
cat >>"$DRILL_DIR/$SRC/keyorix.yaml" <<'YAML'

audit_checkpoints:
  schedule: "3s"
dynamic_secrets:
  insecure_allow_private_network_dynamic_secret_targets: true
  insecure_allow_plaintext_dynamic_secret_transport: true
break_glass:
  enabled: true
  emergency_role: "project_developer"
  default_ttl: "1h"
  max_ttl: "2h"
YAML

step "old audit history ($OLD_AUDIT_EVENTS events, 30 days old: the retention purge will remove them)"
mc "$SRC" seed-audit --count "$OLD_AUDIT_EVENTS" --age-days 30 --tag old --restamp-head 3 >/dev/null \
    || fail "seeding old audit events failed"

srv_start "$SRC" "$PSRC"
seed_data "$SRC" "$PSRC"

# carol_cli <args...>: the CLI as the second MFA user (own session directory), against
# the instance in CAROL_INST on port CAROL_PORT.
CAROL_PW="Second-Op3rator-Passw0rd!-$(rand_hex 6)"
CAROL_INST="$SRC"
CAROL_PORT="$PSRC"
carol_cli() {
    local d="$DRILL_DIR/$CAROL_INST"
    mkdir -p "$d/home-carol"
    (
        cd "$d"
        HOME="$d/home-carol" KEYORIX_CA_FILE="$d/certs/server.crt" KEYORIX_SERVER="https://127.0.0.1:$CAROL_PORT" \
            KEYORIX_PASSWORD="$CAROL_PW" "$DRILL_CLI_BIN" "$@"
    )
}

seed_extras() {
    local d="$DRILL_DIR/$SRC" out
    mkdir -p "$d/home-carol"

    step "second user with MFA (carol, project_viewer) + a group"
    KEYORIX_INITIAL_PASSWORD="$CAROL_PW" cli "$SRC" "$PSRC" user create --username carol --email carol@drill.local >/dev/null \
        || fail "user create carol"
    cli "$SRC" "$PSRC" rbac assign-role --user carol@drill.local --role project_viewer --project default >/dev/null \
        || fail "assign carol project_viewer"
    carol_cli login --server "https://127.0.0.1:$PSRC" --username carol >/dev/null || fail "carol first login"
    out="$(carol_cli mfa enroll)" || fail "carol mfa enroll"
    local csecret
    csecret="$(echo "$out" | grep -E '^  [A-Z2-7]+$' | tr -d '[:space:]')"
    [ -n "$csecret" ] || fail "no MFA secret for carol"
    (umask 077 && printf '%s' "$csecret" >"$d/mfa.carol.secret")
    KEYORIX_MFA_CODE="$(totp_fresh "$csecret")" carol_cli mfa activate >/dev/null || fail "carol mfa activate"
    KEYORIX_MFA_CODE="$(totp_fresh "$csecret")" carol_cli login --server "https://127.0.0.1:$PSRC" --username carol >/dev/null \
        || fail "carol MFA login"
    cli "$SRC" "$PSRC" group create --name platform-team --description "platform on-call" >/dev/null || fail "group create"
    cli "$SRC" "$PSRC" group add-member platform-team --user alice >/dev/null || fail "group add-member alice"
    cli "$SRC" "$PSRC" group add-member platform-team --user carol >/dev/null || fail "group add-member carol"
    cli "$SRC" "$PSRC" rbac assign-role-to-group --help >/dev/null 2>&1 || true
    ok "carol (password + TOTP), group platform-team with 2 members"

    step "more secrets: second project secret with 2 versions, a soft-deleted one, a suspended one"
    (umask 077 && printf 'pay-api-v1-%s' "$(rand_hex 6)" >"$d/val.4")
    cli "$SRC" "$PSRC" secret create --name pay-api-key --from-file ./val.4 --project 1 --environment 1 >/dev/null || fail "create pay-api-key"
    (umask 077 && printf 'pay-api-v2-%s' "$(rand_hex 6)" >"$d/val.4")
    cli "$SRC" "$PSRC" secret update --id 4 --from-file ./val.4 >/dev/null || fail "update pay-api-key"
    cp "$d/val.4" "$d/expect.secret4"
    (umask 077 && printf 'old-cert-%s' "$(rand_hex 6)" >"$d/val.5")
    cli "$SRC" "$PSRC" secret create --name pay-old-cert --from-file ./val.5 --project 1 --environment 1 >/dev/null || fail "create pay-old-cert"
    cli "$SRC" "$PSRC" secret delete --id 5 --force >/dev/null || fail "soft-delete secret 5"
    (umask 077 && printf 'compromised-%s' "$(rand_hex 6)" >"$d/val.6")
    cli "$SRC" "$PSRC" secret create --name pay-compromised --from-file ./val.6 --project 1 --environment 1 >/dev/null || fail "create pay-compromised"
    cli "$SRC" "$PSRC" secret suspend --id 6 --reason "migration drill" >/dev/null || fail "suspend secret 6"
    ok "secret 4 (2 versions), secret 5 (soft-deleted), secret 6 (suspended)"

    step "machine identity with two tokens, one revoked"
    out="$(cli "$SRC" "$PSRC" machine token issue drill-ci --name drill-token-2 --project default --expires-in-days 7)" \
        || fail "second machine token"
    write_bearer "$d/bearer.revoked.hdr" "$(echo "$out" | grep '^Token:' | awk '{print $2}')"
    out="$(cli "$SRC" "$PSRC" machine token list drill-ci --project default)" || fail "machine token list"
    echo "$out" | head -20
    cli "$SRC" "$PSRC" machine token revoke drill-ci 2 --project default --force >/dev/null || fail "machine token revoke"

    step "dynamic-secret config (admin DSN is encrypted at rest)"
    on_pg "$MIGRATE_PG_DSN_FILE3"
    local dyn_dsn
    dyn_dsn="$(cat "$MIGRATE_PG_DSN_FILE3")"
    on_sqlite
    KEYORIX_DYNAMIC_ADMIN_DSN="$dyn_dsn" cli "$SRC" "$PSRC" dynamic-secret create --name drill-pg --project-id 1 --backend postgres \
        --creation-template 'GRANT SELECT ON ALL TABLES IN SCHEMA public TO {{name}};' --default-ttl 600 --max-ttl 3600 >/dev/null \
        || fail "dynamic-secret create"
    cli "$SRC" "$PSRC" dynamic-secret list --project-id 1

    step "break-glass history: carol activates, admin revokes; carol activates again"
    carol_cli break-glass activate --project-id 1 --justification "drill: page at 03:00" --ttl 1h >/dev/null \
        || fail "break-glass activate (1)"
    out="$(cli "$SRC" "$PSRC" break-glass list --project-id 1)" || fail "break-glass list"
    echo "$out" | head -10
    cli "$SRC" "$PSRC" break-glass revoke --project-id 1 --activation-id 1 >/dev/null || fail "break-glass revoke"
    carol_cli break-glass activate --project-id 1 --justification "drill: second incident" --ttl 2h >/dev/null \
        || fail "break-glass activate (2)"
}
seed_extras

step "retention purge through the API: the 30-day-old history goes, a signed re-anchor stays"
out="$(cli "$SRC" "$PSRC" pat create --name purge-job --expires 2099-01-01)" || fail "pat create"
PURGE_TOKEN="$(echo "$out" | grep -oE 'kx_[A-Za-z0-9_-]+' | head -1)"
[ -n "$PURGE_TOKEN" ] || { echo "$out" >&2; fail "no token in pat create output"; }
write_bearer "$DRILL_DIR/$SRC/bearer.pat.hdr" "$PURGE_TOKEN"
(umask 077 && printf '{"retention_days":7}' >"$DRILL_DIR/$SRC/purge.json")
code="$(curl -s -o "$DRILL_DIR/$SRC/purge.out" -w '%{http_code}' --cacert "$DRILL_DIR/$SRC/certs/server.crt" \
    -H @"$DRILL_DIR/$SRC/bearer.pat.hdr" -H 'Content-Type: application/json' -X POST -d @"$DRILL_DIR/$SRC/purge.json" \
    "https://127.0.0.1:$PSRC/api/v1/admin/jobs/purge-audit-logs")"
[ "$code" = "200" ] || { cat "$DRILL_DIR/$SRC/purge.out" >&2; fail "purge-audit-logs returned HTTP $code"; }
PURGED="$(jq -r '.data.deleted_count' "$DRILL_DIR/$SRC/purge.out")"
[ "$PURGED" -ge "$OLD_AUDIT_EVENTS" ] || fail "purge removed $PURGED events, expected >= $OLD_AUDIT_EVENTS"
ok "purge removed $PURGED events"
srv_stop "$SRC"

step "recent audit history ($MIGRATE_AUDIT_EVENTS events) appended through the store's chained write path"
mc "$SRC" seed-audit --count "$MIGRATE_AUDIT_EVENTS" --age-days 1 --tag recent >/dev/null || fail "seeding recent audit events"
step "run the server again so a signed checkpoint covers the new head"
srv_start "$SRC" "$PSRC"
sleep 8
srv_stop "$SRC"

step "export the checkpoint anchor and its key to off-host media (taken BEFORE the move)"
inst_admin "$SRC" audit export-checkpoint --output ./checkpoint-export.json >/dev/null || fail "audit export-checkpoint failed"
inst_admin "$SRC" audit export-checkpoint-key --output ./checkpoint.key >/dev/null || fail "audit export-checkpoint-key failed"
cp "$DRILL_DIR/$SRC/checkpoint-export.json" "$DRILL_DIR/$SRC/checkpoint.key" "$EXT/"

# A chain with a retention gap only verifies VALID when the checkpoint key authenticates
# the gap (without the key it is INDETERMINATE by design), so every verify-audit below
# carries --checkpoint-key-file.
verify_audit "$SRC" --checkpoint-key-file ./checkpoint.key
[ "${AUDIT_COUNT:-0}" -ge 10000 ] || fail "source has only ${AUDIT_COUNT:-0} chained audit events, want >= 10000"
SRC_RETENTION_ANCHOR="$(mc "$SRC" meta --key audit_retention_anchor)" || fail "the source has no audit_retention_anchor (purge did not re-anchor?)"
SRC_EPOCH="$(mc "$SRC" meta --key schema_epoch)" || fail "no schema_epoch in the source"
ok "source: ${AUDIT_COUNT} chained events after a purge of $PURGED, schema_epoch $SRC_EPOCH"

# ============================================================================
# 2. migrate: admin backup (SQLite) -> admin restore (PostgreSQL)
# ============================================================================
step "state to be migrated: per-table row counts + checksums of the SQLite source"
mc "$SRC" table-sums >"$DRILL_DIR/src.sums" || fail "table-sums on the source"
SRC_AUDIT_MAX="$(jq -r 'select(.table=="__audit_max_id") | .count' "$DRILL_DIR/src.sums")"
SRC_ROWS="$(jq -s 'map(select(.table!="__audit_max_id") | .count) | add' "$DRILL_DIR/src.sums")"
ok "source: $(jq -s 'map(select(.table!="__audit_max_id" and .count>0)) | length' "$DRILL_DIR/src.sums") non-empty tables, $SRC_ROWS rows, newest audit id $SRC_AUDIT_MAX"

# the head of the source chain (id, prev_hash, entry_hash), taken before the backup appends its event
SRC_HEAD="$(mc "$SRC" audit-link --after "$SRC_AUDIT_MAX" | head -1)" || fail "audit-link on the source"
SRC_HEAD_ENTRY="$(echo "$SRC_HEAD" | cut -f3)"
[ "$(echo "$SRC_HEAD" | cut -f1)" = "$SRC_AUDIT_MAX" ] && [ -n "$SRC_HEAD_ENTRY" ] || fail "source head row $SRC_AUDIT_MAX not found or has no entry hash"

step "admin backup of the SQLite source (server stopped)"
inst_admin "$SRC" backup --output ./backup.tar.gz >"$DRILL_DIR/backup.log" 2>&1 \
    || { cat "$DRILL_DIR/backup.log" >&2; fail "admin backup failed"; }
cp "$DRILL_DIR/$SRC/backup.tar.gz" "$EXT/backup.tar.gz"
ok "archive $(wc -c <"$EXT/backup.tar.gz" | tr -d ' ') bytes"
# the backup is the only step that writes to the SQLite source: it appends its own
# admin.backup_created audit event to the source chain (after the snapshot, so it is
# not in the archive)
[ "$(mc "$SRC" audit-tail --after "$SRC_AUDIT_MAX" | cut -f2)" = "admin.backup_created" ] \
    || fail "expected exactly one admin.backup_created event appended to the source by the backup"
ok "the backup appended exactly one admin.backup_created event to the SQLite source chain (not part of the archive)"
# the SQLite file as the migration leaves it (the backup is the last thing that touched it)
SRC_DB_SHA="$(shasum -a 256 "$DRILL_DIR/$SRC/keyorix.db" | awk '{print $1}')"

step "admin restore into an EMPTY PostgreSQL database (same command, only the config's database differs)"
pg_target "$DST" "$PDST" "$MIGRATE_PG_DSN_FILE"
on_pg "$MIGRATE_PG_DSN_FILE"
T0=$SECONDS
inst_admin "$DST" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$DRILL_DIR/restore.log" 2>&1 \
    || { cat "$DRILL_DIR/restore.log" >&2; fail "admin restore into PostgreSQL failed"; }
ok "restore took $((SECONDS - T0))s"
grep -q 'VALID' "$DRILL_DIR/restore.log" || { cat "$DRILL_DIR/restore.log" >&2; fail "restore output does not show verify-audit VALID"; }
ok "restore's own verify-audit said VALID"
[ "$(shasum -a 256 "$DRILL_DIR/$SRC/keyorix.db" | awk '{print $1}')" = "$SRC_DB_SHA" ] \
    || fail "the SQLite source file changed during restore"
ok "the SQLite source file is byte-identical before and after the restore"

# ============================================================================
# 3. every row present and equal
# ============================================================================
# compare_to_source <inst>: every table of <inst> (PostgreSQL) equals the SQLite source's state
# at the moment before the backup. Audit events: only those up to the source's newest id (the
# target appends its own admin.restore_* events after them).
compare_to_source() { compare_sums "$DRILL_DIR/src.sums" "$SRC_AUDIT_MAX" "$1"; }
# compare_sums <sums-file> <audit-max-id> <inst>: every table of <inst> equals the sums in the file.
compare_sums() {
    local want="$1" amax="$2" inst="$3" mismatch
    mc "$inst" table-sums --audit-max-id "$amax" >"$DRILL_DIR/$inst.sums" || fail "table-sums on $inst"
    mismatch="$(jq -n -r --slurpfile s "$want" --slurpfile d "$DRILL_DIR/$inst.sums" '
        ($s | map(select(.table != "__audit_max_id") | {(.table): .}) | add) as $S
      | ($d | map(select(.table != "__audit_max_id") | {(.table): .}) | add) as $D
      | $S | keys[]
      | select($S[.].count != ($D[.].count // -1) or $S[.].sha256 != ($D[.].sha256 // ""))
      | "\(.): sqlite \($S[.].count) rows \($S[.].sha256[0:12]), postgres \(($D[.].count // -1)) rows \(($D[.].sha256 // "")[0:12])"')"
    if [ -n "$mismatch" ]; then
        echo "$mismatch" >&2
        fail "tables differ between the SQLite source and the PostgreSQL target ($inst)"
    fi
}

step "per-table row counts + checksums: SQLite source vs PostgreSQL target"
compare_to_source "$DST"
ok "all $(jq -s 'map(select(.table!="__audit_max_id")) | length' "$DRILL_DIR/src.sums") tables equal (counts + checksums), $SRC_ROWS rows"
echo "    (not compared, by design: secret_nodes.cache_epoch, secret_versions.cache_epoch, and system_metadata schema_epoch /"
echo "     schema_min_compatible_epoch / role_permissions_generation -- see scripts/migrate/migratecheck)"
TAIL="$(mc "$DST" audit-tail --after "$SRC_AUDIT_MAX")" || fail "audit-tail on the target"
echo "$TAIL" | cut -f2 | sort | uniq -c | sed 's/^/    audit events appended by the restore: /'
TAIL_EVENTS="$(cut -f2 <<<"$TAIL")"
grep -qx 'admin.restore_completed' <<<"$TAIL_EVENTS" || fail "no admin.restore_completed bridge event on the target"
# head unchanged (same id, same entry hash) and the first event written on PostgreSQL chains onto it
LINK="$(mc "$DST" audit-link --after "$SRC_AUDIT_MAX")" || fail "audit-link on the target"
[ "$(echo "$LINK" | sed -n 1p | cut -f1,3)" = "$(printf '%s\t%s' "$SRC_AUDIT_MAX" "$SRC_HEAD_ENTRY")" ] \
    || fail "migrated head differs from the source head (id $SRC_AUDIT_MAX, entry hash $SRC_HEAD_ENTRY)"
[ "$(echo "$LINK" | sed -n 2p | cut -f2)" = "$SRC_HEAD_ENTRY" ] \
    || fail "the first event written after the migration does not chain onto the migrated head"
ok "head row $SRC_AUDIT_MAX keeps its entry hash and the first new event (id $((SRC_AUDIT_MAX + 1))) chains onto it"

step "audit chain: VALID, continuous, anchor-checked, retention anchor and schema epoch preserved"
cp "$EXT/checkpoint-export.json" "$EXT/checkpoint.key" "$DRILL_DIR/$DST/"
verify_audit "$DST" --checkpoint-key-file ./checkpoint.key
[ "$AUDIT_COUNT" -ge 10000 ] || fail "target chain has only $AUDIT_COUNT events"
out="$(inst_admin "$DST" verify-audit --json --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key 2>&1)" \
    || { echo "$out" >&2; fail "verify-audit with the pre-migration anchor failed on PostgreSQL"; }
echo "$out" | jq -e '.verdict == "VALID" and .external_anchor.authenticated == true' >/dev/null \
    || { echo "$out" >&2; fail "PostgreSQL chain does not verify against the checkpoint exported from SQLite"; }
ok "VALID against the checkpoint exported from the SQLite instance before the move: no new genesis"
DST_RETENTION_ANCHOR="$(mc "$DST" meta --key audit_retention_anchor)" || fail "no audit_retention_anchor on the target"
[ "$DST_RETENTION_ANCHOR" = "$SRC_RETENTION_ANCHOR" ] || fail "retention anchor changed in the move"
ok "retention anchor byte-identical"
DST_EPOCH="$(mc "$DST" meta --key schema_epoch)"
BIN_EPOCH="$("$MC" epoch)"
[ "$DST_EPOCH" = "$SRC_EPOCH" ] && [ "$DST_EPOCH" = "$BIN_EPOCH" ] || fail "schema epoch: source $SRC_EPOCH, target $DST_EPOCH, binary $BIN_EPOCH"
ok "schema_epoch $DST_EPOCH on both sides and in the binary"

# ============================================================================
# 4. the migrated instance works: logins, MFA, decryption, tokens, states
# ============================================================================
# verify_migrated <inst> <port> <label>: the migrated instance works -- logins, MFA, decryption, tokens,
# states, history, dynamic secrets -- and its chain still verifies after the server ran on it. Used for
# the SQLite -> PostgreSQL target and for the PostgreSQL -> SQLite target.
verify_migrated() {
    local inst="$1" port="$2" label="$3" out
    step "boot the server on $label with the migrated data"
    srv_start "$inst" "$port"
    export DRILL_SEED_DIR="$SRC" DRILL_MFA_FROM="$SRC"
    verify_seed "$inst" "$port"
    out="$(cli "$inst" "$port" secret get --id 4 --show-value)" || fail "secret 4 get"
    grep -qF "$(cat "$DRILL_DIR/$SRC/expect.secret4")" <<<"$out" || fail "secret 4 does not decrypt to its latest version"
    [ "$(cli "$inst" "$port" secret versions --id 4 | grep -cE '^[[:space:]]*[0-9]+[[:space:]]')" -ge 2 ] || fail "secret 4 lost a version"
    ok "secret 4 decrypts, 2 versions"
    if cli "$inst" "$port" secret get --id 6 --show-value >/dev/null 2>&1; then fail "suspended secret 6 is readable after the migration"; fi
    ok "suspended secret 6 still refuses value reads"
    if cli "$inst" "$port" secret get --id 5 --show-value >/dev/null 2>&1; then fail "soft-deleted secret 5 is readable after the migration"; fi
    out="$(cli "$inst" "$port" secret trash --project 1)" || fail "secret trash on $label"
    grep -q 'pay-old-cert' <<<"$out" || fail "soft-deleted secret 5 is not in the trash after the migration"
    ok "soft-deleted secret 5 is unreadable and still in the trash"
    [ "$(http_code "$inst" "$port" /api/v1/secrets/1 "$DRILL_DIR/$SRC/bearer.revoked.hdr")" = "401" ] \
        || fail "the REVOKED machine token still authenticates on $label"
    ok "revoked machine token still rejected (401); the live one works (verify_seed)"

    CAROL_INST="$inst"
    CAROL_PORT="$port"
    KEYORIX_MFA_CODE="$(totp_fresh "$(cat "$DRILL_DIR/$SRC/mfa.carol.secret")")" carol_cli login --server "https://127.0.0.1:$port" --username carol >/dev/null \
        || fail "second user's password + TOTP login failed on $label"
    ok "second MFA user logs in with password + TOTP"
    out="$(carol_cli break-glass list --project-id 1)" || fail "break-glass list as carol"
    grep -q 'drill: second incident' <<<"$out" || fail "carol's break-glass history is gone"
    out="$(cli "$inst" "$port" break-glass list --project-id 1)" || fail "break-glass list as admin"
    [ "$(echo "$out" | grep -c 'drill:')" = "2" ] || { echo "$out" >&2; fail "break-glass history is not 2 activations"; }
    ok "break-glass history: 2 activations (one revoked) visible to admin"
    out="$(cli "$inst" "$port" group members platform-team)" || fail "group members"
    if ! { grep -q alice <<<"$out" && grep -q carol <<<"$out"; }; then
        echo "$out" >&2
        fail "group membership lost"
    fi
    ok "group platform-team keeps both members"
    out="$(cli "$inst" "$port" dynamic-secret list --project-id 1)" || fail "dynamic-secret list on $label"
    grep -q drill-pg <<<"$out" || fail "dynamic-secret config lost"
    out="$(cli "$inst" "$port" dynamic-secret issue 1 --ttl 60)" || { echo "$out" >&2; fail "dynamic-secret issue on the migrated config failed (admin DSN no longer decrypts?)"; }
    ok "dynamic-secret config issues a credential (its encrypted admin DSN decrypts with the migrated keys)"
    srv_stop "$inst"
    verify_audit "$inst" --checkpoint-key-file ./checkpoint.key
    ok "after the server ran on $label the chain still verifies"
}

verify_migrated "$DST" "$PDST" PostgreSQL
# the server ran on PostgreSQL and wrote events of its own (logins, reads): they extend the chain
# past what the restore left, and the head row of the move is still the one the source had.
[ "$(mc "$DST" audit-tail --after "$SRC_AUDIT_MAX" | wc -l | tr -d ' ')" -gt "$(echo "$TAIL" | wc -l | tr -d ' ')" ] \
    || fail "the server running on PostgreSQL appended no audit events after the restore"
[ "$(mc "$DST" audit-link --after "$SRC_AUDIT_MAX" | sed -n 1p | cut -f1,3)" = "$(printf '%s\t%s' "$SRC_AUDIT_MAX" "$SRC_HEAD_ENTRY")" ] \
    || fail "the migrated head row changed after the server ran on PostgreSQL"
ok "new events extend the chain on PostgreSQL; the migrated head row is unchanged and the chain verified (exit 0)"

# ============================================================================
# 4b. the other direction: PostgreSQL -> SQLite
# ============================================================================
# The same two commands the other way: `admin backup` of the PostgreSQL instance (the migrated one,
# after the server ran on it), `admin restore` into a config that points at an EMPTY SQLite file.
# Same continuity assertions as the SQLite -> PostgreSQL leg.
BACK=back
PBACK="$(drill_port 23)"
step "PostgreSQL -> SQLite: state to be moved (row counts + checksums of the PostgreSQL instance)"
on_pg "$MIGRATE_PG_DSN_FILE"
mc "$DST" table-sums >"$DRILL_DIR/pg.sums" || fail "table-sums on PostgreSQL"
PG_AUDIT_MAX="$(jq -r 'select(.table=="__audit_max_id") | .count' "$DRILL_DIR/pg.sums")"
PG_ROWS="$(jq -s 'map(select(.table!="__audit_max_id") | .count) | add' "$DRILL_DIR/pg.sums")"
ok "PostgreSQL: $PG_ROWS rows, newest audit id $PG_AUDIT_MAX"
PG_RETENTION_ANCHOR="$(mc "$DST" meta --key audit_retention_anchor)" || fail "no audit_retention_anchor on PostgreSQL"

step "admin backup of the PostgreSQL instance (server stopped)"
inst_admin "$DST" backup --output ./backup-pg.tar.gz >"$DRILL_DIR/backup-pg.log" 2>&1 \
    || { cat "$DRILL_DIR/backup-pg.log" >&2; fail "admin backup of PostgreSQL failed"; }
cp "$DRILL_DIR/$DST/backup-pg.tar.gz" "$EXT/backup-pg.tar.gz"
ok "archive $(wc -c <"$EXT/backup-pg.tar.gz" | tr -d ' ') bytes"

step "admin restore into an EMPTY SQLite database (same command, only the config's database differs)"
mkdir -p "$DRILL_DIR/$BACK/home"
sed -E "s/port: \"$PSRC\"/port: \"$PBACK\"/" "$DRILL_DIR/$SRC/keyorix.yaml" >"$DRILL_DIR/$BACK/keyorix.yaml"
grep -q 'type: sqlite' "$DRILL_DIR/$BACK/keyorix.yaml" || fail "the SQLite target config is not a SQLite config"
cp -R "$DRILL_DIR/$SRC/certs" "$DRILL_DIR/$BACK/certs"
cp -R "$DRILL_DIR/$SRC/secrets" "$DRILL_DIR/$BACK/secrets"
on_sqlite
inst_admin "$BACK" restore --keep-credentials --input "$EXT/backup-pg.tar.gz" >"$DRILL_DIR/restore-back.log" 2>&1 \
    || { cat "$DRILL_DIR/restore-back.log" >&2; fail "admin restore of the PostgreSQL archive into SQLite failed"; }
grep -q 'VALID' "$DRILL_DIR/restore-back.log" || { cat "$DRILL_DIR/restore-back.log" >&2; fail "restore output does not show verify-audit VALID"; }
ok "restore's own verify-audit said VALID"

step "per-table row counts + checksums: PostgreSQL instance vs SQLite target"
compare_sums "$DRILL_DIR/pg.sums" "$PG_AUDIT_MAX" "$BACK"
ok "all $(jq -s 'map(select(.table!="__audit_max_id")) | length' "$DRILL_DIR/pg.sums") tables equal (counts + checksums), $PG_ROWS rows"
BACK_TAIL="$(mc "$BACK" audit-tail --after "$PG_AUDIT_MAX")" || fail "audit-tail on the SQLite target"
BACK_EVENTS="$(cut -f2 <<<"$BACK_TAIL")"
grep -qx 'admin.restore_completed' <<<"$BACK_EVENTS" || fail "no admin.restore_completed bridge event on the SQLite target"

step "audit chain: VALID, anchor-checked against the checkpoint exported before the FIRST move, retention anchor and keys preserved"
cp "$EXT/checkpoint-export.json" "$EXT/checkpoint.key" "$DRILL_DIR/$BACK/"
verify_audit "$BACK" --checkpoint-key-file ./checkpoint.key
out="$(inst_admin "$BACK" verify-audit --json --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key 2>&1)" \
    || { echo "$out" >&2; fail "verify-audit with the pre-migration anchor failed after the round trip"; }
echo "$out" | jq -e '.verdict == "VALID" and .external_anchor.authenticated == true' >/dev/null \
    || { echo "$out" >&2; fail "the chain does not verify against the checkpoint exported from the original SQLite instance"; }
ok "VALID against the checkpoint exported before SQLite -> PostgreSQL: no new genesis after the round trip"
[ "$(mc "$BACK" meta --key audit_retention_anchor)" = "$PG_RETENTION_ANCHOR" ] || fail "retention anchor changed in the move back"
ok "retention anchor byte-identical"
[ "$(mc "$BACK" meta --key schema_epoch)" = "$BIN_EPOCH" ] || fail "schema epoch on the SQLite target is not the binary's"
ok "schema_epoch $BIN_EPOCH"
verify_migrated "$BACK" "$PBACK" SQLite
ok "users, roles, shares, keys, MFA, break-glass history and dynamic secrets all survived the round trip"

# ============================================================================
# 5. failure and rollback
# ============================================================================
# inst_bg <name> <logfile> <cmd...>: start a command in the instance dir in the background and
# leave its PID in BG_PID (exec, so the PID is the command's own, not a wrapper's).
inst_bg() {
    local name="$1" log="$2"; shift 2
    local d="$DRILL_DIR/$name"
    (
        cd "$d"
        # a per-subshell export is the intent
        # shellcheck disable=SC2031
        if [ "$DRILL_BACKEND" = "postgres" ]; then export KEYORIX_DB_PASSWORD="$PG_PASS"; fi
        exec env KEYORIX_CONFIG_PATH=./keyorix.yaml "$@"
    ) >"$log" 2>&1 &
    BG_PID=$!
}

# kill_restore_at <inst> <pattern>: start `admin restore` and kill -9 it as soon as its output shows
# <pattern>. Returns 1 if the restore ran to completion before the pattern appeared.
kill_restore_at() {
    local inst="$1" pattern="$2" log="$DRILL_DIR/kill-$1.log"
    inst_bg "$inst" "$log" "$DRILL_SERVER_BIN" admin restore --keep-credentials --input "$EXT/backup.tar.gz" --config ./keyorix.yaml
    for _ in $(seq 1 4000); do
        grep -q "$pattern" "$log" 2>/dev/null && break
        kill -0 "$BG_PID" 2>/dev/null || break
        sleep 0.02
    done
    if kill -0 "$BG_PID" 2>/dev/null; then
        kill -9 "$BG_PID" 2>/dev/null || true
        wait "$BG_PID" 2>/dev/null || true
        return 0
    fi
    wait "$BG_PID" 2>/dev/null || true
    return 1
}

# restore_cleanup <inst>: start a rolled-back restore over from an empty database. Since #3583/#3618
# restore installs no key file before its data commits, so there are no key files to remove; the
# migrated (empty) schema a kill leaves is what a plain re-run refuses.
restore_cleanup() {
    mc "$1" reset-pg >/dev/null || fail "reset-pg on $1"
}

# failure_leg <label> <log pattern to kill at> <overwrite|cleanup>: kill -9 a restore into database B at
# that point and check what it left: no key file installed (only staged *.restoring-* files and the
# restore journal), no committed row, the SQLite source untouched. Then: a plain re-run is refused
# while the journal exists, `admin restore --recover` rolls the uncommitted restore back (journal and
# staged files gone, still no key file), and the chosen recovery completes it:
#   overwrite  re-run with --overwrite-existing (the migrated, empty schema is all that is replaced)
#   cleanup    recreate the empty database, then a plain re-run
failure_leg() {
    local label="$1" pattern="$2" mode="$3" inst="kill-${1// /-}-$3" f
    step "kill -9 during restore: $label; recover by: $mode"
    pg_target "$inst" "$(drill_port 30)" "$MIGRATE_PG_DSN_FILE2"
    on_pg "$MIGRATE_PG_DSN_FILE2"
    kill_restore_at "$inst" "$pattern" || fail "the restore finished before it could be killed at '$pattern'"
    ok "restore killed (-9) after: $pattern"

    local keys rows ae
    keys=""
    for f in "$DRILL_DIR/$inst/keys"/* "$DRILL_DIR/$inst/keys"/.keyorix-restore-journal.json; do
        [ -e "$f" ] && keys="$keys$(basename "$f") "
    done
    echo "    left behind: [${keys:-nothing}] in keys/"
    for f in dek.key kek.salt; do
        [ ! -e "$DRILL_DIR/$inst/keys/$f" ] || fail "a key file ($f) was installed before the restore's data committed"
    done
    [ -e "$DRILL_DIR/$inst/keys/.keyorix-restore-journal.json" ] || fail "the killed restore left no restore journal"
    if rows="$(mc "$inst" table-sums 2>/dev/null)"; then
        ae="$(echo "$rows" | jq -r 'select(.table=="audit_events") | .count')"
        echo "    left behind: schema present, $(echo "$rows" | jq -s 'map(select(.table!="__audit_max_id")) | map(.count) | add') data rows, $ae audit events"
        [ "$ae" = "0" ] || fail "the load is not atomic: $ae audit events after a kill during the load"
    else
        echo "    left behind: no schema"
    fi
    [ "$(shasum -a 256 "$DRILL_DIR/$SRC/keyorix.db" | awk '{print $1}')" = "$SRC_DB_SHA" ] \
        || fail "the SQLite source changed while a restore was killed"
    ok "no key file installed, no row committed, the SQLite source file is untouched"

    if inst_admin "$inst" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$DRILL_DIR/rerun-$inst.log" 2>&1; then
        fail "a restore was accepted while a killed restore's journal was unresolved"
    fi
    grep -q -- '--recover' "$DRILL_DIR/rerun-$inst.log" \
        || { cat "$DRILL_DIR/rerun-$inst.log" >&2; fail "the refusal does not point at admin restore --recover"; }
    echo "    plain re-run: refused: $(grep -m1 'interrupted' "$DRILL_DIR/rerun-$inst.log" | cut -c1-150)..."
    inst_admin "$inst" restore --recover >"$DRILL_DIR/recover-$inst.log" 2>&1 \
        || { cat "$DRILL_DIR/recover-$inst.log" >&2; fail "admin restore --recover after a killed restore failed"; }
    grep -q 'Rolled back' "$DRILL_DIR/recover-$inst.log" \
        || { cat "$DRILL_DIR/recover-$inst.log" >&2; fail "--recover did not roll back a restore killed before its commit"; }
    keys=""
    for f in "$DRILL_DIR/$inst/keys"/* "$DRILL_DIR/$inst/keys"/.keyorix-restore-journal.json; do
        # dek.lock is the key directory's lock file, present in every install; it is not a key file.
        [ -e "$f" ] && [ "$(basename "$f")" != "dek.lock" ] && keys="$keys$(basename "$f") "
    done
    [ -z "$keys" ] || fail "--recover left files in keys/: $keys"
    ok "--recover rolled back: journal and staged files removed, still no key file"

    case "$mode" in
        overwrite)
            inst_admin "$inst" restore --keep-credentials --input "$EXT/backup.tar.gz" --overwrite-existing >"$DRILL_DIR/restart-$inst.log" 2>&1 \
                || { cat "$DRILL_DIR/restart-$inst.log" >&2; fail "restore --overwrite-existing after --recover failed"; }
            ;;
        cleanup)
            restore_cleanup "$inst"
            inst_admin "$inst" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$DRILL_DIR/restart-$inst.log" 2>&1 \
                || { cat "$DRILL_DIR/restart-$inst.log" >&2; fail "restore into the recreated empty database failed"; }
            ;;
    esac
    grep -q 'VALID' "$DRILL_DIR/restart-$inst.log" || fail "the restarted restore did not report verify-audit VALID"
    compare_to_source "$inst"
    ok "recovery ($mode): the restore runs clean, all tables equal the source"
    verify_audit "$inst" --checkpoint-key-file "$EXT/checkpoint.key"
    mc "$inst" reset-pg >/dev/null || true
}

failure_leg "while migrating the target" "Running migrations against the target database" overwrite
failure_leg "while migrating the target" "Running migrations against the target database" cleanup
failure_leg "while loading rows" "Loading data into the restored database" overwrite
failure_leg "while loading rows" "Loading data into the restored database" cleanup

# keys_listing <inst>: the names of the files in the instance's keys/ directory (journal included).
keys_listing() {
    local f out=""
    for f in "$DRILL_DIR/$1/keys"/* "$DRILL_DIR/$1/keys"/.keyorix-restore-journal.json; do
        [ -e "$f" ] && out="$out$(basename "$f") "
    done
    echo "${out:-nothing}"
}

# require_refusal_text <log> <ere> <what>: a refused restore must be refused FOR THE EXPECTED REASON.
# A non-zero exit alone also passes for a bad DSN, a missing archive or a crash; the captured log
# has to carry the reason. Prints the log and fails when it does not. (scripts/drills/selftest.sh
# extracts this function and runs it against a restore that exits 1 with an unrelated error.)
require_refusal_text() {
    grep -qE "$2" "$1" || { cat "$1" >&2; fail "$3"; }
}

# refusal_legs: restores that must be REFUSED, and what they leave behind (database B, which the
# kill legs above left empty). Asserts the fail-closed properties (the restore exits non-zero, no key
# file is installed or changed, the target database content is unchanged, the SQLite source file is
# untouched); the observed outcome of each leg is printed for the report.
refusal_legs() {
    local first=ne-first second=ne-second wrongpw=wrong-pw diffkeys=diff-keys log rows ae
    step "refusal legs: a non-empty target, a wrong master password, a target that holds other keys"
    on_pg "$MIGRATE_PG_DSN_FILE2"

    # a loaded target: a complete migration into B
    pg_target "$first" "$(drill_port 31)" "$MIGRATE_PG_DSN_FILE2"
    inst_admin "$first" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$DRILL_DIR/ne-first.log" 2>&1 \
        || { cat "$DRILL_DIR/ne-first.log" >&2; fail "setup: restore into B failed"; }
    mc "$first" table-sums >"$DRILL_DIR/ne-before.sums" || fail "table-sums on the loaded target"
    ok "setup: database B holds a complete migration ($(jq -s 'map(select(.table!="__audit_max_id")) | map(.count) | add' "$DRILL_DIR/ne-before.sums") rows)"

    # leg 1: a second restore (an instance with no keys, a plain restore) into the non-empty B
    pg_target "$second" "$(drill_port 32)" "$MIGRATE_PG_DSN_FILE2"
    log="$DRILL_DIR/refuse-nonempty.log"
    if inst_admin "$second" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$log" 2>&1; then
        fail "a restore into a NON-EMPTY PostgreSQL database was accepted"
    fi
    require_refusal_text "$log" 'already has .* table' "the non-empty-target refusal does not say the target already has tables"
    echo "    non-empty target: refused: $(grep -m1 -iE 'not empty|non-empty|already|existing' "$log" | cut -c1-200)"
    echo "    non-empty target: keys/ after the refusal: [$(keys_listing "$second")]"
    [ ! -e "$DRILL_DIR/$second/keys/dek.key" ] && [ ! -e "$DRILL_DIR/$second/keys/kek.salt" ] \
        || fail "a key file was installed although the restore into a non-empty target was refused"
    mc "$first" table-sums >"$DRILL_DIR/ne-after.sums" || fail "table-sums after the refusal"
    cmp -s "$DRILL_DIR/ne-before.sums" "$DRILL_DIR/ne-after.sums" || fail "the non-empty target changed during a refused restore"
    ok "non-empty target refused; no key file installed; every table of B unchanged"

    # the same plain restore from the instance that already holds the right keys
    log="$DRILL_DIR/refuse-nonempty-withkeys.log"
    if inst_admin "$first" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$log" 2>&1; then
        fail "a second plain restore over a loaded target (same instance) was accepted"
    fi
    require_refusal_text "$log" 'already has .* table' "the second plain-restore refusal does not say the target already has tables"
    mc "$first" table-sums >"$DRILL_DIR/ne-after2.sums" || fail "table-sums after the 2nd refusal"
    cmp -s "$DRILL_DIR/ne-before.sums" "$DRILL_DIR/ne-after2.sums" || fail "the loaded target changed during a refused restore"
    ok "second plain restore over the loaded target (instance holding its keys): refused, B unchanged"

    mc "$first" reset-pg >/dev/null || fail "reset-pg after the non-empty legs"

    # leg 2: wrong master password on an empty target
    pg_target "$wrongpw" "$(drill_port 33)" "$MIGRATE_PG_DSN_FILE2"
    log="$DRILL_DIR/refuse-wrongpw.log"
    if inst_run "$wrongpw" env KEYORIX_MASTER_PASSWORD="wrong-$(rand_hex 8)" KEYORIX_CONFIG_PATH=./keyorix.yaml \
        "$DRILL_SERVER_BIN" admin restore --keep-credentials --input "$EXT/backup.tar.gz" --config ./keyorix.yaml >"$log" 2>&1; then
        fail "a restore with a WRONG master password was accepted"
    fi
    echo "    wrong master password: refused: $(grep -m1 -iE 'password|decrypt|key' "$log" | cut -c1-200)"
    echo "    wrong master password: keys/ after the refusal: [$(keys_listing "$wrongpw")]"
    [ ! -e "$DRILL_DIR/$wrongpw/keys/dek.key" ] && [ ! -e "$DRILL_DIR/$wrongpw/keys/kek.salt" ] \
        || fail "a key file was installed by a restore that was refused for a wrong master password"
    if rows="$(mc "$wrongpw" table-sums 2>/dev/null)"; then
        echo "    wrong master password: target B afterwards: schema present, $(echo "$rows" | jq -r 'select(.table=="audit_events") | .count') audit events, $(echo "$rows" | jq -s 'map(select(.table!="__audit_max_id")) | map(.count) | add') rows"
        [ "$(echo "$rows" | jq -r 'select(.table=="audit_events") | .count')" = "0" ] \
            || fail "data was committed by a restore refused for a wrong master password"
    else
        echo "    wrong master password: target B afterwards: no schema"
    fi
    echo "    wrong master password: leftover restore journal: $([ -e "$DRILL_DIR/$wrongpw/keys/.keyorix-restore-journal.json" ] && echo yes || echo no)"
    ok "wrong master password refused; no key file installed; no row committed"
    # the target must still be usable for a correct restore afterwards
    if [ -e "$DRILL_DIR/$wrongpw/keys/.keyorix-restore-journal.json" ]; then
        inst_admin "$wrongpw" restore --recover >/dev/null 2>&1 || fail "--recover after the wrong-password refusal failed"
    fi
    mc "$wrongpw" reset-pg >/dev/null || true

    # leg 3: the target already holds a DIFFERENT key set (an `encryption init` of its own)
    pg_target "$diffkeys" "$(drill_port 34)" "$MIGRATE_PG_DSN_FILE2"
    (umask 077 && mkdir -p "$DRILL_DIR/$diffkeys/keys") && chmod 700 "$DRILL_DIR/$diffkeys/keys"
    inst_admin "$diffkeys" encryption init >/dev/null 2>&1 || fail "setup: encryption init on the other-keys target failed"
    local dek_before
    dek_before="$(shasum -a 256 "$DRILL_DIR/$diffkeys/keys/dek.key" 2>/dev/null | awk '{print $1}')"
    [ -n "$dek_before" ] || fail "setup: the other-keys target has no dek.key"
    log="$DRILL_DIR/refuse-otherkeys.log"
    # `encryption init` also migrated the schema, so this refusal comes from the non-empty-schema
    # check; leg 3b below isolates the key check.
    if inst_admin "$diffkeys" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$log" 2>&1; then
        fail "a restore into a target holding its own keys and schema was accepted"
    fi
    require_refusal_text "$log" 'already has .* table' "the other-keys refusal does not say the target already has tables"
    echo "    target with other keys: refused: $(grep -m1 -iE 'key|exist|already' "$log" | cut -c1-200)"
    [ "$dek_before" = "$(shasum -a 256 "$DRILL_DIR/$diffkeys/keys/dek.key" | awk '{print $1}')" ] \
        || fail "a refused restore replaced the target's existing dek.key"
    ok "target holding other keys (and a schema) refused; its dek.key is unchanged"

    # leg 3b: the same target with its own keys but NO schema (an empty database): only the key check
    # can refuse it now. The keys of another instance must never be replaced by the archive's.
    mc "$diffkeys" reset-pg >/dev/null || fail "reset-pg on the other-keys target"
    log="$DRILL_DIR/refuse-otherkeys-noschema.log"
    if inst_admin "$diffkeys" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$log" 2>&1; then
        fail "a restore into an empty database was accepted although the target holds its own, different keys"
    fi
    echo "    own keys, no schema: refused: $(grep -m1 -iE 'key|exist|already' "$log" | cut -c1-200)"
    grep -q 'already exists and is not empty' "$log" \
        || { cat "$log" >&2; fail "the own-keys refusal does not say which key file blocks the restore"; }
    [ "$dek_before" = "$(shasum -a 256 "$DRILL_DIR/$diffkeys/keys/dek.key" | awk '{print $1}')" ] \
        || fail "a restore refused for the target's own keys replaced its dek.key"
    echo "    own keys, no schema: keys/ after the refusal: [$(keys_listing "$diffkeys")]"
    if rows="$(mc "$diffkeys" table-sums 2>/dev/null)"; then
        ae="$(echo "$rows" | jq -r 'select(.table=="audit_events") | .count')"
        [ -z "$ae" ] || [ "$ae" = "0" ] || fail "data was committed by a restore refused for the target's own keys"
    fi
    [ ! -e "$DRILL_DIR/$diffkeys/keys/.keyorix-restore-journal.json" ] || fail "a restore refused before staging left a restore journal"
    ok "own keys, no schema: refused (exit non-zero, message names the key file); dek.key unchanged, no journal, no row committed"
    [ "$(shasum -a 256 "$DRILL_DIR/$SRC/keyorix.db" | awk '{print $1}')" = "$SRC_DB_SHA" ] \
        || fail "the SQLite source changed during the refusal legs"
    mc "$diffkeys" reset-pg >/dev/null || true
}

# overwrite_empty_leg: `--overwrite-existing` against an EMPTY target (database B, empty after the legs
# above, no key files): the one case where the flag is harmless. It must complete like a plain restore,
# and the chain must be intact and continue. The destructive case (the flag, plus --replace-existing-data,
# against a target that holds data) is documented in docs/operator/drill-sqlite-to-postgres.md and is
# deliberately NOT run here.
overwrite_empty_leg() {
    local inst=ow-empty first_new
    step "--overwrite-existing against an EMPTY target (no schema, no keys)"
    pg_target "$inst" "$(drill_port 35)" "$MIGRATE_PG_DSN_FILE2"
    on_pg "$MIGRATE_PG_DSN_FILE2"
    mc "$inst" reset-pg >/dev/null || fail "reset-pg before the overwrite leg"
    inst_admin "$inst" restore --keep-credentials --input "$EXT/backup.tar.gz" --overwrite-existing >"$DRILL_DIR/overwrite-empty.log" 2>&1 \
        || { cat "$DRILL_DIR/overwrite-empty.log" >&2; fail "restore --overwrite-existing into an EMPTY target failed"; }
    compare_to_source "$inst"
    ok "restore --overwrite-existing into an empty target: all tables equal the source"
    verify_audit "$inst" --checkpoint-key-file "$EXT/checkpoint.key"
    first_new="$(mc "$inst" audit-link --after "$SRC_AUDIT_MAX")" || fail "audit-link on the overwrite target"
    [ "$(echo "$first_new" | sed -n 1p | cut -f1,3)" = "$(printf '%s\t%s' "$SRC_AUDIT_MAX" "$SRC_HEAD_ENTRY")" ] \
        || fail "head of the overwrite target differs from the source head"
    [ "$(echo "$first_new" | sed -n 2p | cut -f2)" = "$SRC_HEAD_ENTRY" ] \
        || fail "the first event after the overwrite restore does not chain onto the head"
    ok "chain VALID, head unchanged, first new event chains onto it"
    mc "$inst" reset-pg >/dev/null || true
}

# keys_sha <inst>: "<sha256>  <name>" for every file in the instance's keys/ (journal included), in
# glob order, so two listings of an untouched directory are identical. dek.lock is the key directory's
# empty lock file, created by any restore attempt, refused or not; it is not a key file.
keys_sha() {
    local f
    for f in "$DRILL_DIR/$1/keys"/* "$DRILL_DIR/$1/keys"/.keyorix-restore-journal.json; do
        [ -e "$f" ] && [ "$(basename "$f")" != "dek.lock" ] \
            && printf '%s  %s\n' "$(shasum -a 256 "$f" | awk '{print $1}')" "$(basename "$f")"
    done
    return 0
}

# populated_target_legs: database B holds a complete migration; every restore below must be REFUSED
# and leave B's rows and the restoring instance's key files byte-identical (sha256 before/after):
#   - a plain restore from an instance with NO keys (the archive's keys must not be installed),
#   - a plain restore from an instance holding ITS OWN, different key set (must not be replaced),
#   - `--overwrite-existing` alone from both (it is the re-run flag for an interrupted restore; on a
#     target that holds rows it also needs --replace-existing-data, which is deliberately not passed).
populated_target_legs() {
    local pop=pop-loaded other=pop-otherkeys empty=pop-nokeys
    local log flags keys_before
    step "populated target: plain and --overwrite-existing restores refused; rows and key files unchanged (sha256)"
    on_pg "$MIGRATE_PG_DSN_FILE2"

    # an instance with its OWN key set: `encryption init` on an empty B, then B emptied again
    pg_target "$other" "$(drill_port 36)" "$MIGRATE_PG_DSN_FILE2"
    (umask 077 && mkdir -p "$DRILL_DIR/$other/keys") && chmod 700 "$DRILL_DIR/$other/keys"
    mc "$other" reset-pg >/dev/null || fail "reset-pg before the populated-target legs"
    inst_admin "$other" encryption init >/dev/null 2>&1 || fail "setup: encryption init on the other-keys instance failed"
    mc "$other" reset-pg >/dev/null || fail "reset-pg after encryption init"

    # populate B with the archive through a third instance (it now holds the archive's keys)
    pg_target "$pop" "$(drill_port 37)" "$MIGRATE_PG_DSN_FILE2"
    inst_admin "$pop" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$DRILL_DIR/pop-load.log" 2>&1 \
        || { cat "$DRILL_DIR/pop-load.log" >&2; fail "setup: restore into B failed"; }
    mc "$pop" table-sums >"$DRILL_DIR/pop-before.sums" || fail "table-sums on the populated target"
    ok "setup: B holds a complete migration ($(jq -s 'map(select(.table!="__audit_max_id")) | map(.count) | add' "$DRILL_DIR/pop-before.sums") rows)"

    pg_target "$empty" "$(drill_port 38)" "$MIGRATE_PG_DSN_FILE2"
    mkdir -p "$DRILL_DIR/$empty/keys"

    local inst
    for inst in "$empty" "$other" "$pop"; do
        for flags in "" "--overwrite-existing"; do
            keys_before="$(keys_sha "$inst")"
            log="$DRILL_DIR/refuse-populated-$inst${flags:+-ow}.log"
            # shellcheck disable=SC2086 # $flags is empty or one fixed flag
            if inst_admin "$inst" restore --keep-credentials --input "$EXT/backup.tar.gz" $flags >"$log" 2>&1; then
                fail "restore ${flags:-(plain)} over a POPULATED target was accepted (instance $inst)"
            fi
            if [ -n "$flags" ]; then
                grep -q -- '--replace-existing-data' "$log" \
                    || { cat "$log" >&2; fail "the --overwrite-existing refusal does not name --replace-existing-data"; }
            else
                # a plain restore must be refused BECAUSE the database holds tables (restore_postgres.go
                # refuseNonEmptyPostgresTarget), not for an unrelated reason such as a bad DSN
                require_refusal_text "$log" 'already has .* table' "the plain-restore refusal does not say the target already has tables (instance $inst)"
            fi
            mc "$pop" table-sums >"$DRILL_DIR/pop-after.sums" || fail "table-sums after the refusal"
            cmp -s "$DRILL_DIR/pop-before.sums" "$DRILL_DIR/pop-after.sums" \
                || fail "populated target changed: restore ${flags:-(plain)} from $inst"
            [ "$keys_before" = "$(keys_sha "$inst")" ] \
                || fail "key files of $inst changed: restore ${flags:-(plain)} refused but touched keys/"
            [ ! -e "$DRILL_DIR/$inst/keys/.keyorix-restore-journal.json" ] \
                || fail "a refused restore left a restore journal ($inst ${flags:-plain})"
            echo "    $inst ${flags:-plain}: refused: $(grep -m1 -iE 'populated|not empty|already|refuses' "$log" | cut -c1-170)"
            echo "    $inst ${flags:-plain}: keys/ sha256 before == after: [$(echo "$keys_before" | awk '{printf "%s:%s ", $2, substr($1,1,12)}')]"
        done
    done
    [ "$(shasum -a 256 "$DRILL_DIR/$SRC/keyorix.db" | awk '{print $1}')" = "$SRC_DB_SHA" ] \
        || fail "the SQLite source changed during the populated-target legs"
    ok "populated target: 6 refusals (3 instances x plain/--overwrite-existing); every table of B and every key file unchanged"
    mc "$pop" reset-pg >/dev/null || true
}

refusal_legs
populated_target_legs
overwrite_empty_leg

step "rollback = do nothing to the SQLite source"
[ "$(shasum -a 256 "$DRILL_DIR/$SRC/keyorix.db" | awk '{print $1}')" = "$SRC_DB_SHA" ] || fail "SQLite source changed"
on_sqlite
srv_start "$SRC" "$PSRC"
login_admin "$SRC" "$PSRC"
ok "the SQLite source still starts and the admin still logs in (rolling back the migration = point the config back at it)"
srv_stop "$SRC"

drill_end "SQLITE -> POSTGRESQL MIGRATION CHECK"