#!/usr/bin/env bash
# scripts/migrate/sqlite-to-pg-kek-tamper-check.sh -- two legs of the SQLite -> PostgreSQL
# growth path that sqlite-to-pg-check.sh does not cover (SQLITE-PG-MIGRATE-VERIFY-2):
#
#   A. a source whose KEK was ROTATED before the move (`admin encryption rotate-kek`): the
#      archive is bound to the NEW passphrase. `admin backup` -> `admin restore` into an empty
#      PostgreSQL database with the new passphrase: every table equal, every secret (also one
#      written after the rotation) decrypts, MFA login, the machine token and its role limits,
#      the soft-deleted secret, chain VALID and extended by new events (offline verify-audit, and
#      the server's own `keyorix audit verify --full` before and after a new write, which also
#      checks the signed verification state); the OLD passphrase is refused and leaves the target
#      untouched. ~500 audit rows ride along.
#   B. a TAMPERED source (one audit row of the SQLite chain edited before the move): the break
#      is reported by verify-audit on the source, and it is not hidden by the move: either the
#      backup/restore refuses, or the migrated database reports the same first broken id.
#
# Usage (two EMPTY PostgreSQL databases, URLs in files so the password never travels on a
# command line):
#   MIGRATE_PG_DSN_FILE=a.txt MIGRATE_PG_DSN_FILE2=b.txt \
#     [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/migrate/sqlite-to-pg-kek-tamper-check.sh
#   A (target of leg A), B (target of leg B and of the old-passphrase refusal; stays empty
#   until leg B).
#   MIGRATE_AUDIT_EVENTS=500   audit rows to seed on top of what the seeding itself writes
#   DRILL_KEEP=1               keep the work area (see scripts/drills/lib.sh)
set -euo pipefail
# shellcheck disable=SC1091 # dynamic path (dirname of BASH_SOURCE); scripts/drills/lib.sh is linted on its own
source "$(dirname "${BASH_SOURCE[0]}")/../drills/lib.sh"

: "${MIGRATE_PG_DSN_FILE:?set MIGRATE_PG_DSN_FILE to a file holding the URL of an EMPTY PostgreSQL database}"
: "${MIGRATE_PG_DSN_FILE2:?set MIGRATE_PG_DSN_FILE2 to a file holding the URL of a second EMPTY database}"
MIGRATE_AUDIT_EVENTS="${MIGRATE_AUDIT_EVENTS:-500}"

DRILL_BACKEND=sqlite
drill_begin migrate-kek-tamper
SRC=src
DST=dst
TAM=tam
TDST=tdst
PSRC="$(drill_port 31)"
PDST="$(drill_port 32)"
PTDST="$(drill_port 33)"
EXT="$DRILL_DIR/external-media"
mkdir -p "$EXT"
MC="$DRILL_DIR/bin/migratecheck"
(cd "$DRILL_REPO_ROOT" && GOWORK=off go build -o "$MC" scripts/migrate/migratecheck/main.go) \
    || fail "migratecheck build failed"

OLD_PW="$KEYORIX_MASTER_PASSWORD"
NEW_PW="drill-rotated-$(rand_hex 16)"

on_sqlite() { DRILL_BACKEND=sqlite; }
# shellcheck disable=SC2034 # DRILL_BACKEND is read by scripts/drills/lib.sh
on_pg() { DRILL_BACKEND=postgres; pg_parse "$1"; }

mc() {
    local name="$1"; shift
    inst_run "$name" env KEYORIX_CONFIG_PATH=./keyorix.yaml "$MC" "$1" --config ./keyorix.yaml "${@:2}"
}

# pg_target <name> <port> <dsn-file> <source-instance>: a fresh target: the source's config, certs and
# secrets, NO keys, pointed at an empty PostgreSQL database.
pg_target() {
    local name="$1" port="$2" dsnfile="$3" from="$4" d="$DRILL_DIR/$1"
    mkdir -p "$d/home"
    cp "$DRILL_DIR/$from/keyorix.yaml" "$d/keyorix.yaml"
    cp -R "$DRILL_DIR/$from/certs" "$d/certs"
    cp -R "$DRILL_DIR/$from/secrets" "$d/secrets"
    pg_parse "$dsnfile"
    sed -i.bak -E \
        -e "s/port: \"$PSRC\"/port: \"$port\"/" \
        -e 's/^  type: sqlite.*/  type: postgres/' \
        -e "s|^    path: \"keyorix.db\"|    host: \"$PG_HOST\"\n    port: \"$PG_PORT\"\n    name: \"$PG_DB\"\n    user: \"$PG_USER\"\n    ssl_mode: disable|" \
        "$d/keyorix.yaml"
    rm -f "$d/keyorix.yaml.bak"
    grep -q 'type: postgres' "$d/keyorix.yaml" || fail "pg_target: config edit did not take ($name)"
}

compare_sums() { # <sums-file> <audit-max-id> <inst>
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

# create_status <inst> <port> <hdr>: HTTP status of a secret create with a machine token that only
# holds project_viewer.
create_status() {
    local d="$DRILL_DIR/$1"
    printf '%s' '{"name":"viewer-must-not-write","value":"x","type":"generic","project_id":1,"environment_id":1}' |
        curl -s -o /dev/null -w '%{http_code}' --cacert "$d/certs/server.crt" -H @"$3" \
            -H 'Content-Type: application/json' -X POST -d @- \
            "https://127.0.0.1:$2/api/v1/secrets"
}

# ============================================================================
# A. rotated KEK
# ============================================================================
step "SQLite source: init, seed, soft-deleted secret, rotate-kek, a secret written after the rotation"
on_sqlite
inst_new "$SRC" "$PSRC"
srv_start "$SRC" "$PSRC"
seed_data "$SRC" "$PSRC"
d="$DRILL_DIR/$SRC"
(umask 077 && printf 'old-cert-%s' "$(rand_hex 6)" >"$d/val.4")
cli "$SRC" "$PSRC" secret create --name pay-old-cert --from-file ./val.4 --project 1 --environment 1 >/dev/null || fail "create secret 4"
cli "$SRC" "$PSRC" secret delete --id 4 --force >/dev/null || fail "soft-delete secret 4"
srv_stop "$SRC"
KEYS_OLD="$(shasum -a 256 "$d/keys/dek.key" "$d/keys/kek.salt" | cut -d' ' -f1 | tr -d '\n')"
# shellcheck disable=SC2016 # the single-quoted script is expanded by the inner bash, on purpose
out="$(env KEYORIX_NEW_MASTER_PASSWORD="$NEW_PW" bash -c 'cd "$1" && shift && exec "$@"' _ "$d" \
    env KEYORIX_CONFIG_PATH=./keyorix.yaml "$DRILL_SERVER_BIN" admin encryption rotate-kek --confirm --config ./keyorix.yaml 2>&1)" \
    || { echo "$out" >&2; fail "rotate-kek failed"; }
grep -q 'KEK rotation complete' <<<"$out" || { echo "$out" >&2; fail "rotate-kek did not report completion"; }
KEYS_NEW="$(shasum -a 256 "$d/keys/dek.key" "$d/keys/kek.salt" | cut -d' ' -f1 | tr -d '\n')"
[ "$KEYS_OLD" != "$KEYS_NEW" ] || fail "rotate-kek left the key files unchanged"
export KEYORIX_MASTER_PASSWORD="$NEW_PW"
srv_start "$SRC" "$PSRC"
verify_seed "$SRC" "$PSRC"
(umask 077 && printf 'post-kek-%s' "$(rand_hex 6)" >"$d/val.5")
cli "$SRC" "$PSRC" secret create --name post-kek --from-file ./val.5 --project 1 --environment 1 >/dev/null || fail "create post-rotation secret"
cp "$d/val.5" "$d/expect.secret5"
SRC_VIEWER_STATUS="$(create_status "$SRC" "$PSRC" "$d/bearer.machine.hdr")"
[ "$SRC_VIEWER_STATUS" = "403" ] || fail "on SQLite a project_viewer machine token creating a secret got HTTP $SRC_VIEWER_STATUS, want 403"
ok "source: the rotated KEK is in use (key files changed), secrets 1-3 and 5 readable, a viewer token's write is 403"
srv_stop "$SRC"
mc "$SRC" seed-audit --count "$MIGRATE_AUDIT_EVENTS" --age-days 1 --tag recent >/dev/null || fail "seeding audit rows"
verify_audit "$SRC"
[ "${AUDIT_COUNT:-0}" -ge "$MIGRATE_AUDIT_EVENTS" ] || fail "source has only ${AUDIT_COUNT:-0} chained events"

step "state to be migrated, then admin backup under the NEW passphrase"
mc "$SRC" table-sums >"$DRILL_DIR/src.sums" || fail "table-sums on the source"
SRC_AUDIT_MAX="$(jq -r 'select(.table=="__audit_max_id") | .count' "$DRILL_DIR/src.sums")"
SRC_ROWS="$(jq -s 'map(select(.table!="__audit_max_id") | .count) | add' "$DRILL_DIR/src.sums")"
SRC_HEAD_ENTRY="$(mc "$SRC" audit-link --after "$SRC_AUDIT_MAX" | head -1 | cut -f3)"
[ -n "$SRC_HEAD_ENTRY" ] || fail "source head row has no entry hash"
cp -R "$DRILL_DIR/$SRC" "$DRILL_DIR/$TAM-pre"   # the source as it is BEFORE the backup appends its event (leg B starts from it)
inst_admin "$SRC" backup --output ./backup.tar.gz >"$DRILL_DIR/backup.log" 2>&1 || { cat "$DRILL_DIR/backup.log" >&2; fail "admin backup failed"; }
cp "$d/backup.tar.gz" "$EXT/backup.tar.gz"
[ "$(mc "$SRC" audit-tail --after "$SRC_AUDIT_MAX" | cut -f2)" = "admin.backup_created" ] \
    || fail "expected exactly one admin.backup_created event appended to the source by the backup"
SRC_DB_SHA="$(shasum -a 256 "$d/keyorix.db" | awk '{print $1}')"
ok "$SRC_ROWS rows in the source; the backup appended one admin.backup_created event to the SOURCE chain (not in the archive)"

step "the OLD passphrase is refused and the PostgreSQL target is left untouched"
pg_target "$TDST" "$PTDST" "$MIGRATE_PG_DSN_FILE2" "$SRC"
on_pg "$MIGRATE_PG_DSN_FILE2"
if out="$(KEYORIX_MASTER_PASSWORD="$OLD_PW" inst_admin "$TDST" restore --input "$EXT/backup.tar.gz" 2>&1)"; then
    echo "$out" >&2; fail "restore with the pre-rotation passphrase succeeded"
fi
grep -qiE 'passphrase|unwrap' <<<"$out" || { echo "$out" >&2; fail "refusal does not name the passphrase"; }
[ ! -e "$DRILL_DIR/$TDST/keys/dek.key" ] && [ ! -e "$DRILL_DIR/$TDST/keys/kek.salt" ] || fail "refused restore installed key files"
ok "refused: $(echo "$out" | tail -1); no key files installed"

step "admin restore into an EMPTY PostgreSQL database with the NEW passphrase"
pg_target "$DST" "$PDST" "$MIGRATE_PG_DSN_FILE" "$SRC"
on_pg "$MIGRATE_PG_DSN_FILE"
# --keep-credentials: this check is a byte-faithful move (every table's checksum, the source's
# machine token still authenticating); a restore ends the archive's credentials by default.
inst_admin "$DST" restore --keep-credentials --input "$EXT/backup.tar.gz" >"$DRILL_DIR/restore.log" 2>&1 \
    || { cat "$DRILL_DIR/restore.log" >&2; fail "admin restore into PostgreSQL failed"; }
grep -q 'VALID' "$DRILL_DIR/restore.log" || { cat "$DRILL_DIR/restore.log" >&2; fail "restore output does not show verify-audit VALID"; }
[ "$(shasum -a 256 "$d/keyorix.db" | awk '{print $1}')" = "$SRC_DB_SHA" ] || fail "the SQLite source changed during the restore"
{ cmp "$d/keys/dek.key" "$DRILL_DIR/$DST/keys/dek.key" && cmp "$d/keys/kek.salt" "$DRILL_DIR/$DST/keys/kek.salt"; } \
    || fail "the rotated key files were not carried over unchanged"
ok "restore VALID; source file byte-identical; the rotated key files arrive unchanged"

step "per-table counts + checksums, and the audit record the migration itself writes"
compare_sums "$DRILL_DIR/src.sums" "$SRC_AUDIT_MAX" "$DST"
ok "all $(jq -s 'map(select(.table!="__audit_max_id")) | length' "$DRILL_DIR/src.sums") tables equal, $SRC_ROWS rows"
TAIL="$(mc "$DST" audit-tail --after "$SRC_AUDIT_MAX")" || fail "audit-tail on the target"
echo "$TAIL" | cut -f2 | sort | uniq -c | sed 's/^/    audit events appended by the restore: /'
TAIL_EVENTS="$(cut -f2 <<<"$TAIL")"
grep -qx 'admin.restore_completed' <<<"$TAIL_EVENTS" || fail "no admin.restore_completed event on the target"
LINK="$(mc "$DST" audit-link --after "$SRC_AUDIT_MAX")" || fail "audit-link on the target"
[ "$(echo "$LINK" | sed -n 1p | cut -f3)" = "$SRC_HEAD_ENTRY" ] || fail "migrated head differs from the source head"
[ "$(echo "$LINK" | sed -n 2p | cut -f2)" = "$SRC_HEAD_ENTRY" ] || fail "the first event after the move does not chain onto the migrated head"
verify_audit "$DST"
ok "head row $SRC_AUDIT_MAX unchanged; the restore's own event chains onto it; verify-audit VALID"

step "boot the server on PostgreSQL: logins, decryption, shares, tokens, role limits, soft delete"
srv_start "$DST" "$PDST"
export DRILL_SEED_DIR="$SRC" DRILL_MFA_FROM="$SRC"
verify_seed "$DST" "$PDST"
out="$(cli "$DST" "$PDST" secret get --id 5 --show-value)" || fail "post-rotation secret get"
grep -qF "$(cat "$d/expect.secret5")" <<<"$out" || fail "the secret written after the KEK rotation does not decrypt on PostgreSQL"
if cli "$DST" "$PDST" secret get --id 4 --show-value >/dev/null 2>&1; then fail "soft-deleted secret 4 is readable on PostgreSQL"; fi
out="$(cli "$DST" "$PDST" secret trash --project 1)" || fail "secret trash on PostgreSQL"
grep -q 'pay-old-cert' <<<"$out" || fail "soft-deleted secret 4 is not in the trash on PostgreSQL"
[ "$(create_status "$DST" "$PDST" "$d/bearer.machine.hdr")" = "$SRC_VIEWER_STATUS" ] \
    || fail "the viewer token's write is no longer HTTP $SRC_VIEWER_STATUS on PostgreSQL"
ok "secrets 1-3 and 5 decrypt, share intact, MFA login, machine token read ok and write 403, secret 4 still soft-deleted"
# The server-side verify also checks the signed verification state the server keeps (and which the
# rotated KEK's audit key must have carried over); the offline verify-audit above does not read it.
out="$(cli "$DST" "$PDST" audit verify --full 2>&1)" || { echo "$out" >&2; fail "audit verify --full on PostgreSQL failed"; }
grep -q 'Audit chain: VALID' <<<"$out" || { echo "$out" >&2; fail "audit verify --full on PostgreSQL is not VALID"; }
(umask 077 && printf 'post-move-%s' "$(rand_hex 6)" >"$DRILL_DIR/$DST/val.6")
cli "$DST" "$PDST" secret create --name post-move --from-file ./val.6 --project 1 --environment 1 >/dev/null \
    || fail "create a secret on PostgreSQL after the move"
out="$(cli "$DST" "$PDST" audit verify --full 2>&1)" || { echo "$out" >&2; fail "second audit verify --full on PostgreSQL failed"; }
grep -q 'Audit chain: VALID' <<<"$out" || { echo "$out" >&2; fail "audit verify --full after new writes on PostgreSQL is not VALID"; }
ok "keyorix audit verify --full on PostgreSQL: VALID after the move and again after a new secret was written"
srv_stop "$DST"
verify_audit "$DST"
[ "$(mc "$DST" audit-tail --after "$SRC_AUDIT_MAX" | wc -l | tr -d ' ')" -gt "$(echo "$TAIL" | wc -l | tr -d ' ')" ] \
    || fail "the server on PostgreSQL appended no audit events"
[ "$(mc "$DST" audit-link --after "$SRC_AUDIT_MAX" | sed -n 1p | cut -f3)" = "$SRC_HEAD_ENTRY" ] || fail "migrated head changed after the server ran"
ok "new events extend the chain on PostgreSQL without a break (verify-audit VALID after the server ran)"

# ============================================================================
# B. tampered source
# ============================================================================
step "tamper ONE audit row of a copy of the SQLite source before the move"
on_sqlite
cp -R "$DRILL_DIR/$TAM-pre" "$DRILL_DIR/$TAM"
rm -f "$DRILL_DIR/$TAM/server.pid" "$DRILL_DIR/$TAM/backup.tar.gz"
TID=$((SRC_AUDIT_MAX / 2))
sqlite3 "$DRILL_DIR/$TAM/keyorix.db" "UPDATE audit_events SET event_type = 'tampered.event' WHERE id = $TID" || fail "cannot tamper row $TID"
out="$(inst_admin "$TAM" verify-audit 2>&1)" && { echo "$out" >&2; fail "verify-audit on the tampered source exited 0"; }
echo "$out" | grep -E 'Verdict|first broken' | sed 's/^/    source: /'
grep -qE '^Verdict: BROKEN$' <<<"$out" || { echo "$out" >&2; fail "verify-audit on the tampered source is not BROKEN"; }
grep -qE "first broken id: +$TID\$" <<<"$out" || { echo "$out" >&2; fail "verify-audit does not name row $TID as the first broken id"; }
ok "source: BROKEN, first broken id $TID"

step "admin backup + restore of the tampered source into an EMPTY PostgreSQL database"
# `admin backup` does not verify the chain (it copies rows); the restore does, before install, and refuses it.
inst_admin "$TAM" backup --output ./backup.tar.gz >"$DRILL_DIR/tam-backup.log" 2>&1 \
    || { cat "$DRILL_DIR/tam-backup.log" >&2; fail "admin backup of the tampered source failed"; }
ok "backup of the tampered source succeeds (it does not verify the chain: the check is on the source and on restore)"
pg_target "$TDST-b" "$PTDST" "$MIGRATE_PG_DSN_FILE2" "$TAM"
on_pg "$MIGRATE_PG_DSN_FILE2"
RS_RC=0
inst_admin "$TDST-b" restore --input "$DRILL_DIR/$TAM/backup.tar.gz" >"$DRILL_DIR/tam-restore.log" 2>&1 || RS_RC=$?
[ "$RS_RC" != 0 ] || { cat "$DRILL_DIR/tam-restore.log" >&2; fail "restore of a tampered chain exited 0"; }
grep -q "verify-audit on the restored database: BROKEN" "$DRILL_DIR/tam-restore.log" \
    || { cat "$DRILL_DIR/tam-restore.log" >&2; fail "restore did not report BROKEN"; }
grep -q "event #$TID" "$DRILL_DIR/tam-restore.log" || { cat "$DRILL_DIR/tam-restore.log" >&2; fail "restore did not name event #$TID"; }
grep -q 'refusing to restore: the archive.s audit chain is BROKEN' "$DRILL_DIR/tam-restore.log" \
    || { cat "$DRILL_DIR/tam-restore.log" >&2; fail "restore did not refuse the BROKEN chain"; }
[ ! -e "$DRILL_DIR/$TDST-b/keys/dek.key" ] && [ ! -e "$DRILL_DIR/$TDST-b/keys/kek.salt" ] || fail "refused restore installed key files"
ok "restore exit $RS_RC: BROKEN at event #$TID, refused before install; no key files installed"

echo "SQLITE -> POSTGRESQL KEK/TAMPER CHECK PASSED"
