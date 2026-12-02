#!/usr/bin/env bash
# scripts/pg-migration-proof/proof.sh -- pilot-readiness proof (R1.8) that an installation can move
# from SQLite to PostgreSQL without losing data or breaking the audit chain.
#
# The supported path is `keyorix-server admin backup` + `admin restore` into an EMPTY PostgreSQL
# database (docs/SELF_HOSTING.md "Moving from SQLite to Postgres"). scripts/migrate/sqlite-to-pg-check.sh
# already drills it at scale; THIS script covers what the pilot checklist asks for and that drill does
# not: an install that has been through rotate-kek BEFORE the move, a personal access token and a MFA
# recovery code on the target, a second rotate-kek and a DEK rotation ON PostgreSQL, a backup of the
# PostgreSQL instance restored into a second empty PostgreSQL database, and the rollback to the
# untouched SQLite file. Secret values are compared by SHA-256 only and never printed; tokens, TOTP
# secrets and recovery codes live in 0600 files inside the work area and are never echoed.
#
# Usage (two EMPTY PostgreSQL databases, URLs in files so the password never travels on argv):
#   PROOF_PG_DSN_FILE=a.txt PROOF_PG_DSN_FILE2=b.txt [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] \
#     scripts/pg-migration-proof/proof.sh
#   A: target of the SQLite -> PostgreSQL move.  B: target of the PostgreSQL -> PostgreSQL restore.
#   PROOF_FILLER_SECRETS=20   extra secrets, so the audit chain holds well over 50 events
#   DRILL_KEEP=1              keep the work area (see scripts/drills/lib.sh)
# Without either DSN file it prints `SKIP postgres: ...` and exits 0. After the rotate-kek on
# PostgreSQL the pre-move checkpoint key must read INDETERMINATE (checkpoint_key_superseded), not BROKEN.
# The last line is `SQLITE -> POSTGRESQL PROOF PASSED`.
set -euo pipefail
shopt -s inherit_errexit
# shellcheck source=../drills/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../drills/lib.sh"

# No PostgreSQL at all: say so and exit 0 (a skipped proof, not a failed one). One of the two set is a
# misconfiguration and still fails below.
if [ -z "${PROOF_PG_DSN_FILE:-}${PROOF_PG_DSN_FILE2:-}" ]; then
    drill_skip_all postgres "PROOF_PG_DSN_FILE and PROOF_PG_DSN_FILE2 are not set (no EMPTY PostgreSQL databases): the SQLite -> PostgreSQL proof, including its stale-checkpoint-key probe, did not run"
fi
: "${PROOF_PG_DSN_FILE:?set PROOF_PG_DSN_FILE to a file holding the URL of an EMPTY PostgreSQL database}"
: "${PROOF_PG_DSN_FILE2:?set PROOF_PG_DSN_FILE2 to a file holding the URL of a second EMPTY database}"
FILLER="${PROOF_FILLER_SECRETS:-20}"

DRILL_BACKEND=sqlite
drill_begin pg-migration-proof
SRC=src
DST=dst
BAK=bak
PSRC="$(drill_port 31)"
PDST="$(drill_port 32)"
PBAK="$(drill_port 33)"
EXT="$DRILL_DIR/external-media"
mkdir -p "$EXT"
MC="$DRILL_DIR/bin/migratecheck"
(cd "$DRILL_REPO_ROOT" && GOWORK=off go build -o "$MC" scripts/migrate/migratecheck/main.go) \
    || fail "migratecheck build failed"

OLD_PW="$KEYORIX_MASTER_PASSWORD"
NEW_PW1="proof-kek1-$(rand_hex 16)"
NEW_PW2="proof-kek2-$(rand_hex 16)"
CAROL_PW="Second-Op3rator-Passw0rd!-$(rand_hex 6)"

on_sqlite() { DRILL_BACKEND=sqlite; }
on_pg() { DRILL_BACKEND=postgres; pg_parse "$1"; }
mc() { local name="$1"; shift; inst_run "$name" env KEYORIX_CONFIG_PATH=./keyorix.yaml "$MC" "$1" --config ./keyorix.yaml "${@:2}"; }

# the instance carol's CLI talks to (changes as the proof moves from backend to backend)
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

# pg_target <name> <port> <dsn-file>: what an operator copies to the new host: config, certs, secrets,
# NO keys, with storage.type postgres and the database block pointing at an empty database.
pg_target() {
    local name="$1" port="$2" dsnfile="$3" from="$4" d="$DRILL_DIR/$1" fromport="$5"
    mkdir -p "$d/home"
    cp "$DRILL_DIR/$from/keyorix.yaml" "$d/keyorix.yaml"
    cp -R "$DRILL_DIR/$from/certs" "$d/certs"
    cp -R "$DRILL_DIR/$from/secrets" "$d/secrets"
    pg_parse "$dsnfile"
    if grep -q '^  type: sqlite' "$d/keyorix.yaml"; then
        sed -i.bak -E \
            -e "s/port: \"$fromport\"/port: \"$port\"/" \
            -e 's/^  type: sqlite.*/  type: postgres/' \
            -e "s|^    path: \"keyorix.db\"|    host: \"$PG_HOST\"\n    port: \"$PG_PORT\"\n    name: \"$PG_DB\"\n    user: \"$PG_USER\"\n    ssl_mode: disable|" \
            "$d/keyorix.yaml"
    else
        # PostgreSQL -> PostgreSQL: only the database name is rewritten. Host, port and user stay those
        # of the first database, so both databases must live on ONE server under ONE user (as with kpg);
        # the password comes from the second DSN through pg_parse.
        sed -i.bak -E -e "s/port: \"$fromport\"/port: \"$port\"/" -e "s/name: \"[a-z0-9_]+\"/name: \"$PG_DB\"/" "$d/keyorix.yaml"
    fi
    rm -f "$d/keyorix.yaml.bak"
    grep -q 'type: postgres' "$d/keyorix.yaml" || fail "pg_target: config edit did not take ($name)"
}

# secret_hash <inst> <port> <id> <bearer-file>: SHA-256 of the secret's current value (never printed)
secret_hash() {
    local v
    v="$(http_body "$1" "$2" "/api/v1/secrets/$3?include_value=true" "$4" | jq -r '.data.value // .data.secret.value // empty')"
    [ -n "$v" ] || fail "secret $3 has no readable value on $1"
    printf '%s' "$v" | shasum -a 256 | cut -c1-64
}
# hashes_of <inst> <port> <bearer-file> <outfile>: "id hash" for every proof secret
SECRET_IDS=""
hashes_of() {
    local id h
    : >"$4"
    for id in $SECRET_IDS; do
        # assign first: a failure inside "$(...)" used as a printf argument would not trip errexit
        h="$(secret_hash "$1" "$2" "$id" "$3")"
        printf '%s %s\n' "$id" "$h" >>"$4"
    done
    hashes_complete "$4"
}
# hashes_complete <file>: one "<id> <64-hex>" line per proof secret, nothing empty or malformed
hashes_complete() {
    local want got
    want="$(wc -w <<<"$SECRET_IDS" | tr -d ' ')"
    got="$(grep -cE '^[0-9]+ [0-9a-f]{64}$' "$1" || true)"
    [ "$want" -ge 1 ] && [ "$got" = "$want" ] || fail "incomplete hash file $1: $got valid lines, want $want"
}
# check_hashes <inst> <port> <label>: login as admin over the API, every secret hash equals the baseline
check_hashes() {
    local hdr="$DRILL_DIR/$1/bearer.admin.hdr"
    api_login "$1" "$2" admin "$DRILL_ADMIN_PASSWORD" "$(cat "$DRILL_DIR/$SRC/mfa.secret")" "$hdr"
    hashes_of "$1" "$2" "$hdr" "$DRILL_DIR/$1.hashes"
    if ! cmp -s "$DRILL_DIR/baseline.hashes" "$DRILL_DIR/$1.hashes"; then
        diff "$DRILL_DIR/baseline.hashes" "$DRILL_DIR/$1.hashes" >&2 || true
        fail "secret hashes differ from the SQLite baseline on $1 ($3)"
    fi
    ok "$(wc -l <"$DRILL_DIR/baseline.hashes" | tr -d ' ') secret values read back with the same SHA-256 ($3)"
}
check_pat() { # <inst> <port> <label>
    [ "$(http_code "$1" "$2" /api/v1/projects "$DRILL_DIR/$SRC/bearer.pat.hdr")" = "200" ] || fail "the personal access token does not work on $1 ($3)"
    ok "personal access token authenticates ($3)"
}
check_machine() { # <inst> <port> <label>
    [ "$(http_code "$1" "$2" "/api/v1/secrets/1?include_value=true" "$DRILL_DIR/$SRC/bearer.machine.hdr")" = "200" ] || fail "the machine token does not work on $1 ($3)"
    ok "machine-identity token reads a secret ($3)"
}
carol_totp_login() { # <label>
    KEYORIX_MFA_CODE="$(totp_fresh "$(cat "$DRILL_DIR/$SRC/mfa.carol.secret")")" carol_cli login --server "https://127.0.0.1:$CAROL_PORT" --username carol >/dev/null \
        || fail "carol password + TOTP login failed ($1)"
    ok "second user (carol): password + TOTP login ($1)"
}
admin_cli_login() { # <inst> <port> <label>
    DRILL_MFA_FROM="$SRC" login_admin "$1" "$2"
    ok "admin: password + TOTP login through the CLI ($3)"
}

# probe_audit <inst> <label> [verify-audit args]: offline verify-audit that RECORDS the verdict and the
# reason and never aborts, to show what an operator sees with a given key/anchor after a rotation.
probe_audit() {
    local name="$1" label="$2" out rc=0
    shift 2
    out="$(inst_admin "$name" verify-audit "$@" 2>&1)" || rc=$?
    echo "    probe [$label] exit=$rc $(grep -E '^Verdict:' <<<"$out" | head -1)"
    # verify-audit indents "reason:" and prints the checkpoint verdict on the line AFTER "Checkpoint:"
    { grep -E -A1 '^( +reason: |Checkpoint:$)' <<<"$out" | grep -vE '^(--|Checkpoint:)$' | head -3 | cut -c1-230 | sed -E 's/^ +/        /'; } || true
}
# fresh_key <inst> <name>: export the checkpoint key and anchor as the instance holds them NOW
fresh_key() {
    inst_admin "$1" audit export-checkpoint-key --output "./$2.key" >/dev/null || fail "export-checkpoint-key after rotation failed ($2)"
    inst_admin "$1" audit export-checkpoint --output "./$2.json" >/dev/null || fail "export-checkpoint after rotation failed ($2)"
    cp "$DRILL_DIR/$1/$2.key" "$DRILL_DIR/$1/$2.json" "$EXT/"
}

rotate_kek() { # <inst> <old-pw> <new-pw> (server stopped)
    local out
    out="$(KEYORIX_MASTER_PASSWORD="$2" KEYORIX_NEW_MASTER_PASSWORD="$3" inst_admin "$1" encryption rotate-kek --confirm 2>&1)" \
        || { echo "$out" | sed -E 's/(password|passphrase)[^ ]*( +[^ ]+)?/\1<redacted>/gI' >&2; fail "rotate-kek failed on $1"; }
    grep -q 'KEK rotation complete' <<<"$out" || { echo "$out" | sed -E 's/(password|passphrase)[^ ]*( +[^ ]+)?/\1<redacted>/gI' >&2; fail "rotate-kek did not report completion on $1"; }
}

# ============================================================================
# 1. SQLite installation with real state
# ============================================================================
step "SQLite installation: init + migrate (break-glass enabled, signed checkpoints every 3 s)"
inst_new "$SRC" "$PSRC"
cat >>"$DRILL_DIR/$SRC/keyorix.yaml" <<'YAML'

audit_checkpoints:
  schedule: "3s"
break_glass:
  enabled: true
  emergency_role: "project_developer"
  default_ttl: "1h"
  max_ttl: "2h"
YAML
srv_start "$SRC" "$PSRC"
seed_data "$SRC" "$PSRC"   # admin with MFA, alice, 3 secrets (secret 1: 3 versions), share, machine identity + token

d="$DRILL_DIR/$SRC"
step "second MFA user (carol) with recovery codes kept in a 0600 file"
KEYORIX_INITIAL_PASSWORD="$CAROL_PW" cli "$SRC" "$PSRC" user create --username carol --email carol@drill.local >/dev/null || fail "user create carol"
cli "$SRC" "$PSRC" rbac assign-role --user carol@drill.local --role project_viewer --project default >/dev/null || fail "assign carol project_viewer"
carol_cli login --server "https://127.0.0.1:$PSRC" --username carol >/dev/null || fail "carol first login"
out="$(carol_cli mfa enroll)" || fail "carol mfa enroll"
csecret="$(echo "$out" | grep -E '^  [A-Z2-7]+$' | tr -d '[:space:]')"
[ -n "$csecret" ] || fail "no MFA secret for carol"
(umask 077 && printf '%s' "$csecret" >"$d/mfa.carol.secret")
out="$(KEYORIX_MFA_CODE="$(totp_fresh "$csecret")" carol_cli mfa activate)" || fail "carol mfa activate"
(umask 077 && awk '/Save these recovery codes/ {f=1; next} f && NF {print $1}' <<<"$out" >"$d/carol.recovery")
RC_N="$(wc -l <"$d/carol.recovery" | tr -d ' ')"
[ "$RC_N" -ge 2 ] || fail "carol got $RC_N recovery codes, want >= 2"
ok "carol enrolled; $RC_N recovery codes captured (not printed)"
carol_totp_login "sqlite"
# one recovery code is consumed on SQLite: it must stay consumed on PostgreSQL
KEYORIX_MFA_CODE="$(sed -n 1p "$d/carol.recovery")" carol_cli login --server "https://127.0.0.1:$PSRC" --username carol >/dev/null \
    || fail "carol recovery-code login failed on SQLite"
ok "carol: login with recovery code #1 works on SQLite (consumed)"

step "personal access token (PAT)"
out="$(cli "$SRC" "$PSRC" pat create --name proof-pat --expires 2099-01-01)" || fail "pat create"
PAT="$(echo "$out" | grep -oE 'kx_[A-Za-z0-9_-]+' | head -1)"
[ -n "$PAT" ] || fail "no token in pat create output"
write_bearer "$d/bearer.pat.hdr" "$PAT"
PAT=""
check_pat "$SRC" "$PSRC" "sqlite"

step "more secrets: a 2-version secret, $FILLER filler secrets (audit volume)"
(umask 077 && printf 'pay-api-v1-%s' "$(rand_hex 6)" >"$d/val.4")
cli "$SRC" "$PSRC" secret create --name pay-api-key --from-file ./val.4 --project 1 --environment 1 >/dev/null || fail "create pay-api-key"
(umask 077 && printf 'pay-api-v2-%s' "$(rand_hex 6)" >"$d/val.4")
cli "$SRC" "$PSRC" secret update --id 4 --from-file ./val.4 >/dev/null || fail "update pay-api-key"
SECRET_IDS="1 2 3 4"
for i in $(seq 1 "$FILLER"); do
    id=$((4 + i))
    (umask 077 && printf 'filler-%s-%s' "$i" "$(rand_hex 8)" >"$d/val.f")
    cli "$SRC" "$PSRC" secret create --name "filler-$i" --from-file ./val.f --project 1 --environment 1 >/dev/null || fail "create filler-$i"
    SECRET_IDS="$SECRET_IDS $id"
done
rm -f "$d/val.f"
ok "secrets: $SECRET_IDS"

step "break-glass: carol activates (config: break_glass.enabled)"
carol_cli break-glass activate --project-id 1 --justification "proof: page at 03:00" --ttl 1h >/dev/null || fail "break-glass activate"
out="$(cli "$SRC" "$PSRC" break-glass list --project-id 1)" || fail "break-glass list"
BG_LINES="$(echo "$out" | wc -l | tr -d ' ')"
# id, user, role of each activation (the state column can change with the clock, so it is not compared)
bg_rows() { awk '/^[0-9]/ {print $1, $2, $4}' <<<"$1"; }
bg_rows "$out" >"$DRILL_DIR/bg.before"
[ -s "$DRILL_DIR/bg.before" ] || fail "break-glass list shows no activation rows to compare"
echo "$out" | head -5
ok "break-glass activation recorded ($BG_LINES output lines)"
srv_stop "$SRC"

# ---- rotate-kek on SQLite BEFORE the move: its audit event must be in the migrated chain ----
step "rotate-kek on the SQLite install (server stopped): the new passphrase is the one the migration uses"
rotate_kek "$SRC" "$OLD_PW" "$NEW_PW1"
export KEYORIX_MASTER_PASSWORD="$NEW_PW1"
ok "rotate-kek complete; SQLite install now opens with the new passphrase"
srv_start "$SRC" "$PSRC"
hdr="$d/bearer.admin.hdr"
api_login "$SRC" "$PSRC" admin "$DRILL_ADMIN_PASSWORD" "$(cat "$d/mfa.secret")" "$hdr"
hashes_of "$SRC" "$PSRC" "$hdr" "$DRILL_DIR/baseline.hashes"
ok "baseline: $(wc -l <"$DRILL_DIR/baseline.hashes" | tr -d ' ') secret value hashes taken on SQLite after rotate-kek"
check_machine "$SRC" "$PSRC" "sqlite"
sleep 8   # one signed audit checkpoint over the final head
srv_stop "$SRC"

step "export the off-host audit anchor + checkpoint key (BEFORE the move)"
inst_admin "$SRC" audit export-checkpoint --output ./checkpoint-export.json >/dev/null || fail "audit export-checkpoint failed"
inst_admin "$SRC" audit export-checkpoint-key --output ./checkpoint.key >/dev/null || fail "audit export-checkpoint-key failed"
cp "$d/checkpoint-export.json" "$d/checkpoint.key" "$EXT/"

step "SQLite baseline: keyorix-server admin verify-audit"
verify_audit "$SRC"
SRC_AUDIT_COUNT="$AUDIT_COUNT"
[ "${SRC_AUDIT_COUNT:-0}" -ge 50 ] || fail "the source chain holds only ${SRC_AUDIT_COUNT:-0} events, want >= 50"
verify_audit "$SRC" --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key
echo "    audit event types matching 'kek' in the source chain:"
mc "$SRC" audit-tail --after 0 | cut -f2 | grep -i kek | sort | uniq -c | sed 's/^/      /' || true
[ "$(mc "$SRC" audit-tail --after 0 | cut -f2 | grep -ci 'kek')" -ge 1 ] || fail "no KEK rotation audit event in the SQLite chain"
ok "SQLite chain: $SRC_AUDIT_COUNT events, VALID (also against the off-host anchor); rotate-kek event present"

mc "$SRC" table-sums >"$DRILL_DIR/src.sums" || fail "table-sums on the source"
SRC_AUDIT_MAX="$(jq -r 'select(.table=="__audit_max_id") | .count' "$DRILL_DIR/src.sums")"
SRC_ROWS="$(jq -s 'map(select(.table!="__audit_max_id") | .count) | add' "$DRILL_DIR/src.sums")"
ok "source: $(jq -s 'map(select(.table!="__audit_max_id" and .count>0)) | length' "$DRILL_DIR/src.sums") non-empty tables, $SRC_ROWS rows, newest audit id $SRC_AUDIT_MAX"
SRC_HEAD_ENTRY="$(mc "$SRC" audit-link --after "$SRC_AUDIT_MAX" | head -1 | cut -f3)"
[ -n "$SRC_HEAD_ENTRY" ] || fail "no entry hash on the source head row"

# ============================================================================
# 2. the documented migration: admin backup (SQLite) -> admin restore (PostgreSQL)
# ============================================================================
step "SQLITE_SHA before: the SQLite file"
SHA_BEFORE="$(shasum -a 256 "$d/keyorix.db" | cut -c1-64)"
ok "keyorix.db sha256 $SHA_BEFORE"
step "admin backup of the stopped SQLite instance"
inst_admin "$SRC" backup --output ./backup.tar.gz >"$DRILL_DIR/backup.log" 2>&1 || { cat "$DRILL_DIR/backup.log" >&2; fail "admin backup failed"; }
cp "$d/backup.tar.gz" "$EXT/backup.tar.gz"
SHA_AFTER_BACKUP="$(shasum -a 256 "$d/keyorix.db" | cut -c1-64)"
ok "archive $(wc -c <"$EXT/backup.tar.gz" | tr -d ' ') bytes; keyorix.db sha256 after backup $SHA_AFTER_BACKUP (backup appends one admin.backup_created event)"

step "admin restore into an EMPTY PostgreSQL database"
pg_target "$DST" "$PDST" "$PROOF_PG_DSN_FILE" "$SRC" "$PSRC"
on_pg "$PROOF_PG_DSN_FILE"
T0=$SECONDS
inst_admin "$DST" restore --input "$EXT/backup.tar.gz" >"$DRILL_DIR/restore.log" 2>&1 || { cat "$DRILL_DIR/restore.log" >&2; fail "admin restore into PostgreSQL failed"; }
grep -q 'VALID' "$DRILL_DIR/restore.log" || { cat "$DRILL_DIR/restore.log" >&2; fail "restore output does not show verify-audit VALID"; }
ok "restore took $((SECONDS - T0))s; its own verify-audit said VALID"
[ "$(shasum -a 256 "$d/keyorix.db" | cut -c1-64)" = "$SHA_AFTER_BACKUP" ] || fail "the SQLite file changed during restore"
ok "the SQLite file is byte-identical before and after the restore"

# ============================================================================
# 3. verify on PostgreSQL
# ============================================================================
step "per-table row counts + checksums, SQLite source vs PostgreSQL"
mc "$DST" table-sums --audit-max-id "$SRC_AUDIT_MAX" >"$DRILL_DIR/dst.sums" || fail "table-sums on the target"
mismatch="$(jq -n -r --slurpfile s "$DRILL_DIR/src.sums" --slurpfile d "$DRILL_DIR/dst.sums" '
    ($s | map(select(.table != "__audit_max_id") | {(.table): .}) | add) as $S
  | ($d | map(select(.table != "__audit_max_id") | {(.table): .}) | add) as $D
  | $S | keys[]
  | select($S[.].count != ($D[.].count // -1) or $S[.].sha256 != ($D[.].sha256 // ""))
  | "\(.): sqlite \($S[.].count) rows, postgres \(($D[.].count // -1)) rows"')"
[ -z "$mismatch" ] || { echo "$mismatch" >&2; fail "tables differ between SQLite and PostgreSQL"; }
NT="$(jq -s 'map(select(.table!="__audit_max_id")) | length' "$DRILL_DIR/src.sums")"
ok "all $NT tables equal (counts + order-independent SHA-256 of every row), $SRC_ROWS rows"
jq -r 'select(.table!="__audit_max_id" and .count>0) | "\(.table)\t\(.count)"' "$DRILL_DIR/src.sums" >"$DRILL_DIR/table-counts.tsv"
echo "    non-empty tables (name, rows) -> $DRILL_DIR/table-counts.tsv"
head -40 "$DRILL_DIR/table-counts.tsv" | sed 's/^/      /'

step "audit chain continues (no new genesis)"
TAIL="$(mc "$DST" audit-tail --after "$SRC_AUDIT_MAX")" || fail "audit-tail on the target"
echo "$TAIL" | cut -f2 | sort | uniq -c | sed 's/^/    events appended by the restore: /'
echo "$TAIL" | cut -f2 | grep -qx 'admin.restore_completed' || fail "no admin.restore_completed event on the target"
LINK="$(mc "$DST" audit-link --after "$SRC_AUDIT_MAX")" || fail "audit-link on the target"
[ "$(echo "$LINK" | sed -n 1p | cut -f1,3)" = "$(printf '%s\t%s' "$SRC_AUDIT_MAX" "$SRC_HEAD_ENTRY")" ] || fail "migrated head differs from the source head"
[ "$(echo "$LINK" | sed -n 2p | cut -f2)" = "$SRC_HEAD_ENTRY" ] || fail "first event after the move does not chain onto the migrated head"
ok "head row $SRC_AUDIT_MAX keeps its entry hash; the next event chains onto it"
verify_audit "$DST"
verify_audit "$DST" --anchor "$EXT/checkpoint-export.json" --checkpoint-key-file "$EXT/checkpoint.key"
DST_AUDIT_COUNT_1="$AUDIT_COUNT"

step "PostgreSQL server boots; logins, PAT, machine token, secrets"
CAROL_INST="$DST"
CAROL_PORT="$PDST"
srv_start "$DST" "$PDST"
admin_cli_login "$DST" "$PDST" "postgres"
carol_totp_login "postgres"
if KEYORIX_MFA_CODE="$(sed -n 1p "$d/carol.recovery")" carol_cli login --server "https://127.0.0.1:$PDST" --username carol >"$DRILL_DIR/rc1.out" 2>&1; then
    fail "recovery code #1 (consumed on SQLite) was accepted again on PostgreSQL"
fi
# refused for the right reason (the server's invalid-code answer), not a transient connection error
grep -qi 'invalid or expired code' "$DRILL_DIR/rc1.out" || fail "recovery code #1 failed, but not with the invalid-code answer (see $DRILL_DIR/rc1.out)"
ok "carol: recovery code #1, consumed on SQLite, is refused on PostgreSQL (invalid-code answer)"
KEYORIX_MFA_CODE="$(sed -n 2p "$d/carol.recovery")" carol_cli login --server "https://127.0.0.1:$PDST" --username carol >/dev/null \
    || fail "carol recovery-code #2 login failed on PostgreSQL"
ok "carol: login with the unused recovery code #2 works on PostgreSQL"
check_pat "$DST" "$PDST" "postgres"
check_machine "$DST" "$PDST" "postgres"
check_hashes "$DST" "$PDST" "postgres, right after the move"
out2="$(cli "$DST" "$PDST" break-glass list --project-id 1)" || fail "break-glass list on PostgreSQL"
[ "$(echo "$out2" | wc -l | tr -d ' ')" = "$BG_LINES" ] || fail "break-glass list differs after the move"
bg_rows "$out2" >"$DRILL_DIR/bg.after"
cmp -s "$DRILL_DIR/bg.before" "$DRILL_DIR/bg.after" || { diff "$DRILL_DIR/bg.before" "$DRILL_DIR/bg.after" >&2 || true; fail "break-glass list rows (id, user, role) differ after the move"; }
ok "break-glass activation history unchanged"
cli "$DST" "$PDST" project list >/dev/null || fail "project list on PostgreSQL"
(umask 077 && printf 'post-migration-%s' "$(rand_hex 6)" >"$DRILL_DIR/$DST/val.new")
cli "$DST" "$PDST" secret create --name post-migration --from-file ./val.new --project 1 --environment 1 >/dev/null || fail "write on PostgreSQL failed"
ok "a new secret can be written on PostgreSQL"
sleep 8
srv_stop "$DST"
verify_audit "$DST" --anchor "$EXT/checkpoint-export.json" --checkpoint-key-file "$EXT/checkpoint.key"
DST_AUDIT_COUNT_2="$AUDIT_COUNT"
[ "$DST_AUDIT_COUNT_2" -gt "$SRC_AUDIT_COUNT" ] || fail "the chain did not grow past the source count ($SRC_AUDIT_COUNT -> $DST_AUDIT_COUNT_2)"
ok "chain after the server ran on PostgreSQL: $DST_AUDIT_COUNT_2 events (source $SRC_AUDIT_COUNT), VALID against the pre-move anchor"

# ---- KEK and DEK on the new backend --------------------------------------------------------
step "rotate-kek ON PostgreSQL (second rotation), then a DEK rotation"
rotate_kek "$DST" "$NEW_PW1" "$NEW_PW2"
: >"$DRILL_DIR/$DST/server.log"
if (srv_start "$DST" "$PDST") >/dev/null 2>&1; then srv_stop "$DST"; fail "server started with the OLD passphrase after rotate-kek on PostgreSQL"; fi
rm -f "$DRILL_DIR/$DST/server.pid"
grep -q 'KEK derivation' "$DRILL_DIR/$DST/server.log" || fail "the old passphrase start failed, but not on KEK derivation (see $DRILL_DIR/$DST/server.log)"
ok "the previous passphrase is refused at start (KEK derivation failed)"
export KEYORIX_MASTER_PASSWORD="$NEW_PW2"
srv_start "$DST" "$PDST"
check_hashes "$DST" "$PDST" "postgres, after rotate-kek"
sleep 8
srv_stop "$DST"
step "audit verification after rotate-kek: the pre-move key/anchor versus a freshly exported key"
probe_audit "$DST" "no key, no anchor"
probe_audit "$DST" "pre-move key + pre-move anchor" --anchor "$EXT/checkpoint-export.json" --checkpoint-key-file "$EXT/checkpoint.key"
# the pre-move key was exported before this rotate-kek: superseded, never read as tampering (#4922)
stale_key_probe "$DST" "$EXT/checkpoint.key" --anchor "$EXT/checkpoint-export.json"
fresh_key "$DST" after-kek2
probe_audit "$DST" "fresh key, no anchor" --checkpoint-key-file "$EXT/after-kek2.key"
probe_audit "$DST" "fresh key + fresh anchor" --anchor "$EXT/after-kek2.json" --checkpoint-key-file "$EXT/after-kek2.key"
probe_audit "$DST" "fresh key + pre-move anchor" --anchor "$EXT/checkpoint-export.json" --checkpoint-key-file "$EXT/after-kek2.key"
out="$(inst_admin "$DST" encryption rotate --confirm 2>&1)" || { echo "$out" | head -20 >&2; fail "DEK rotation on PostgreSQL failed"; }
ok "DEK rotation complete"
srv_start "$DST" "$PDST"
check_hashes "$DST" "$PDST" "postgres, after DEK rotation"
check_pat "$DST" "$PDST" "postgres, after DEK rotation"
sleep 8
srv_stop "$DST"
inst_admin "$DST" encryption validate >/dev/null 2>&1 || fail "encryption validate failed on PostgreSQL"
ok "encryption validate passes"
step "audit verification after the DEK rotation"
probe_audit "$DST" "pre-move key + pre-move anchor" --anchor "$EXT/checkpoint-export.json" --checkpoint-key-file "$EXT/checkpoint.key"
probe_audit "$DST" "after-kek2 key + anchor" --anchor "$EXT/after-kek2.json" --checkpoint-key-file "$EXT/after-kek2.key"
fresh_key "$DST" after-dek
verify_audit "$DST" --anchor "$EXT/after-dek.json" --checkpoint-key-file "$EXT/after-dek.key"
DST_AUDIT_COUNT_3="$AUDIT_COUNT"
[ "$(mc "$DST" audit-tail --after 0 | cut -f2 | grep -ci 'kek')" -ge 2 ] || fail "expected the SQLite and the PostgreSQL rotate-kek events in the chain"
ok "chain: $DST_AUDIT_COUNT_3 events, VALID; both rotate-kek events present"

# ---- backup and restore on the new backend ---------------------------------------------------
step "backup of the PostgreSQL instance, restored into a second EMPTY PostgreSQL database"
mc "$DST" table-sums >"$DRILL_DIR/dst2.sums" || fail "table-sums on the PostgreSQL source of the second backup"
DST_AUDIT_MAX="$(jq -r 'select(.table=="__audit_max_id") | .count' "$DRILL_DIR/dst2.sums")"
inst_admin "$DST" backup --output ./pg-backup.tar.gz >"$DRILL_DIR/pgbackup.log" 2>&1 || { cat "$DRILL_DIR/pgbackup.log" >&2; fail "admin backup on PostgreSQL failed"; }
cp "$DRILL_DIR/$DST/pg-backup.tar.gz" "$EXT/pg-backup.tar.gz"
ok "archive $(wc -c <"$EXT/pg-backup.tar.gz" | tr -d ' ') bytes"
pg_target "$BAK" "$PBAK" "$PROOF_PG_DSN_FILE2" "$DST" "$PDST"
on_pg "$PROOF_PG_DSN_FILE2"
inst_admin "$BAK" restore --input "$EXT/pg-backup.tar.gz" >"$DRILL_DIR/pgrestore.log" 2>&1 || { cat "$DRILL_DIR/pgrestore.log" >&2; fail "admin restore PostgreSQL -> PostgreSQL failed"; }
grep -q 'VALID' "$DRILL_DIR/pgrestore.log" || fail "PostgreSQL restore output does not show VALID"
mc "$BAK" table-sums --audit-max-id "$DST_AUDIT_MAX" >"$DRILL_DIR/bak.sums" || fail "table-sums on the restored copy"
mismatch="$(jq -n -r --slurpfile s "$DRILL_DIR/dst2.sums" --slurpfile d "$DRILL_DIR/bak.sums" '
    ($s | map(select(.table != "__audit_max_id") | {(.table): .}) | add) as $S
  | ($d | map(select(.table != "__audit_max_id") | {(.table): .}) | add) as $D
  | $S | keys[]
  | select($S[.].count != ($D[.].count // -1) or $S[.].sha256 != ($D[.].sha256 // ""))
  | "\(.): source \($S[.].count) rows, restored \(($D[.].count // -1)) rows"')"
# secret_versions.cache_epoch is a trigger-maintained read-cache stamp, like the documented
# secret_nodes.cache_epoch (not carried over by design), but scripts/migrate/migratecheck exempts only the
# latter: after the DEK rotation above the stamp is non-zero on the source and 0 on the restore. Accept
# that ONE difference only after proving every other column of every row is identical.
CE_NOTE=""
if [ -n "$mismatch" ]; then
    [ "$(echo "$mismatch" | cut -d: -f1 | sort -u)" = "secret_versions" ] || { echo "$mismatch" >&2; fail "tables differ between the PostgreSQL instance and its restore"; }
    mc "$DST" rows --key secret_versions | sed -E 's/^cache_epoch=[0-9]+ \| //' >"$DRILL_DIR/sv.a"
    mc "$BAK" rows --key secret_versions | sed -E 's/^cache_epoch=[0-9]+ \| //' >"$DRILL_DIR/sv.b"
    cmp -s "$DRILL_DIR/sv.a" "$DRILL_DIR/sv.b" || { echo "$mismatch" >&2; fail "secret_versions differs in more than cache_epoch"; }
    CE_NOTE="; secret_versions differs ONLY in cache_epoch ($(wc -l <"$DRILL_DIR/sv.a" | tr -d ' ') rows, all other columns incl. ciphertext identical)"
fi
ok "restore into the second database: all $NT tables equal$CE_NOTE"
verify_audit "$BAK" --anchor "$EXT/after-dek.json" --checkpoint-key-file "$EXT/after-dek.key"
CAROL_INST="$BAK"
CAROL_PORT="$PBAK"
srv_start "$BAK" "$PBAK"
check_hashes "$BAK" "$PBAK" "restored PostgreSQL copy"
check_pat "$BAK" "$PBAK" "restored PostgreSQL copy"
admin_cli_login "$BAK" "$PBAK" "restored PostgreSQL copy"
srv_stop "$BAK"

# ============================================================================
# 4. rollback: the SQLite file is untouched and usable
# ============================================================================
step "rollback: point the config back at the SQLite file"
on_sqlite
[ "$(shasum -a 256 "$d/keyorix.db" | cut -c1-64)" = "$SHA_AFTER_BACKUP" ] || fail "the SQLite file changed during the PostgreSQL phases"
ok "keyorix.db is byte-identical to its state right after the backup (only the backup's own event was ever written)"
export KEYORIX_MASTER_PASSWORD="$NEW_PW1"
CAROL_INST="$SRC"
CAROL_PORT="$PSRC"
srv_start "$SRC" "$PSRC"
check_hashes "$SRC" "$PSRC" "sqlite after the move"
check_pat "$SRC" "$PSRC" "sqlite after the move"
admin_cli_login "$SRC" "$PSRC" "sqlite after the move"
srv_stop "$SRC"
verify_audit "$SRC" --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key
ok "SQLite rollback target: starts, same secrets, PAT and MFA login work, chain VALID ($AUDIT_COUNT events = source $SRC_AUDIT_COUNT + backup event + runtime events)"

step "summary"
echo "    sqlite chain before the move : $SRC_AUDIT_COUNT events (VALID)"
echo "    postgres after the restore   : $DST_AUDIT_COUNT_1 events (VALID)"
echo "    postgres after server runs   : $DST_AUDIT_COUNT_2 events (VALID)"
echo "    postgres after KEK+DEK rot.  : $DST_AUDIT_COUNT_3 events (VALID)"
echo "    tables compared              : $NT, rows $SRC_ROWS"
drill_end "SQLITE -> POSTGRESQL PROOF"
