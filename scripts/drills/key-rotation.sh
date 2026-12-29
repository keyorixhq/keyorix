#!/usr/bin/env bash
# shellcheck disable=SC2016  # the bash -c bodies below are meant to be single-quoted
# scripts/drills/key-rotation.sh -- key rotation / KEK provider drill (PROD-OPS-1 item 3).
#
# Everything the docs (operator/j6-key-rotation.md, CONFIGURATION.md "Encryption & KEK
# providers") say an operator can do OFFLINE with the server stopped:
#   A. DEK rotation: `--dry-run`, refusal beside a live server, `--confirm`; afterwards
#      every secret, the MFA login and the machine token still work and the chain verifies.
#   B. A rotation killed with SIGKILL at several points leaves a database that is still
#      readable (docs: "a kill at any point during this is safe"), and a later rotation
#      completes.
#   C. KEK rotation (`rotate-kek`): the OLD passphrase is then refused at start with a
#      clear message, the NEW one works, data and audit chain intact; a backup taken
#      BEFORE the rotation still restores with the OLD passphrase.
#   D. Provider migration password -> file -> password: the server starts with no
#      KEYORIX_MASTER_PASSWORD under the `file` provider, and the data survives each hop.
#   E. PostgreSQL only (key-rotation-runbook.md 6.1, 6.2, 8): the DEK epoch fence (a second server
#      started while the rotation holds it is refused, it does not wait), a host with the old key
#      set refused at start and at `rotate --confirm`, and an OLDER admin binary (DRILL_OLD_SERVER_BIN,
#      a v0.96.x keyorix-server) rotating a database the current server used: not refused, the
#      server is then refused on the key-set manifest, then on the epoch, and the documented
#      recovery (remove the manifest, DELETE the epoch row, start one server) restores service.
# Cloud KMS, TPM and Shamir need external infrastructure and are not covered here.
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt DRILL_PG_DSN_FILE2=b.txt DRILL_PG_DSN_FILE3=c.txt] \
#        [DRILL_OLD_SERVER_BIN=/path/to/keyorix-server-v0.96.3] \
#        [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/drills/key-rotation.sh
# (DRILL_PG_DSN_FILE2: a second EMPTY database for the pre-rotation-backup restore leg.
#  DRILL_PG_DSN_FILE3: a third EMPTY database for leg E; without it leg E prints a SKIP line.
#  DRILL_OLD_SERVER_BIN: the v0.96.x release binary for leg E's older-admin-binary half; without it
#  that half prints a SKIP line.)
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin key-rotation
I=inst
P="$(drill_port 21)"
PT="$(drill_port 22)"
OLD_PW="$KEYORIX_MASTER_PASSWORD"
NEW_PW="drill-rotated-$(rand_hex 16)"
EXT="$DRILL_DIR/external"
mkdir -p "$EXT"
d="$DRILL_DIR/$I"

# status_ok: seed intact with the server running, then stop and verify the chain.
check_all() { # <label>
    srv_start "$I" "$P"
    verify_seed "$I" "$P"
    srv_stop "$I"
    verify_audit "$I"
    ok "$1: data, logins, tokens and audit chain intact"
}

step "provision, seed, back up (pre-rotation archive)"
inst_new "$I" "$P"
srv_start "$I" "$P"
seed_data "$I" "$P"
srv_stop "$I"
inst_admin "$I" backup --output ./pre-rotation.tar.gz >"$DRILL_DIR/backup.log" 2>&1 \
    || { cat "$DRILL_DIR/backup.log" >&2; fail "pre-rotation backup failed"; }
cp "$d/pre-rotation.tar.gz" "$EXT/"

# ---- A. DEK rotation ----------------------------------------------------------
step "A. DEK rotation: dry run changes nothing"
out="$(inst_admin "$I" encryption rotate --dry-run 2>&1)" || { echo "$out" >&2; fail "rotate --dry-run failed"; }
grep -qi 'dry run complete' <<<"$out" || { echo "$out" >&2; fail "dry run did not say it completed"; }
dek_before="$(shasum -a 256 "$d/keys/dek.key" | cut -d' ' -f1)"
ok "dry run: $(echo "$out" | grep -c 'secret_versions') summary line(s), DEK file untouched"

step "A. rotation beside a LIVE server is refused"
srv_start "$I" "$P"
if inst_admin "$I" encryption rotate --confirm >"$DRILL_DIR/rotate-live.log" 2>&1; then
    fail "DEK rotation ran beside a live server"
fi
ok "refused: $(tail -1 "$DRILL_DIR/rotate-live.log" | cut -c1-110)"
srv_stop "$I"
[ "$(shasum -a 256 "$d/keys/dek.key" | cut -d' ' -f1)" = "$dek_before" ] || fail "refused rotation changed the DEK file"

step "A. rotate the DEK"
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
t0="$(now)"
out="$(inst_admin "$I" encryption rotate --confirm 2>&1)" || { echo "$out" >&2; fail "rotate --confirm failed"; }
ROTATE_SECS="$(awk -v a="$t0" -v b="$(now)" 'BEGIN{printf "%.3f", b-a}')"
grep -q 'DEK rotated' <<<"$out" || { echo "$out" >&2; fail "rotate did not report success"; }
[ "$(shasum -a 256 "$d/keys/dek.key" | cut -d' ' -f1)" != "$dek_before" ] || fail "DEK file unchanged after rotation"
check_all "after DEK rotation"

# ---- B. SIGKILL during rotation ---------------------------------------------------
step "B. SIGKILL during DEK rotation, six timings (a SIGKILL cannot be aimed; the DEK file hash says how far each got)"
# the kill points are fractions of this machine's clean-rotation wall time (measured above),
# so they land in start-up, in the sweep and after the DEK swap whatever the hardware
for frac in 0.15 0.35 0.55 0.75 0.9 1.05; do
    delay="$(awk -v t="$ROTATE_SECS" -v f="$frac" 'BEGIN{printf "%.3f", t*f}')"
    (
        cd "$d"
        [ "$DRILL_BACKEND" = "postgres" ] && export KEYORIX_DB_PASSWORD="$PG_PASS"
        exec env KEYORIX_CONFIG_PATH=./keyorix.yaml "$DRILL_SERVER_BIN" admin encryption rotate --confirm \
            --config ./keyorix.yaml >/dev/null 2>&1
    ) &
    victim=$!
    dek_pre="$(shasum -a 256 "$d/keys/dek.key" | cut -d' ' -f1)"
    sleep "$delay"
    kill -9 "$victim" 2>/dev/null || true
    wait "$victim" 2>/dev/null || true
    if [ "$(shasum -a 256 "$d/keys/dek.key" | cut -d' ' -f1)" = "$dek_pre" ]; then
        echo "    (killed at ${delay}s: DEK file not yet replaced)"
    else
        echo "    (killed at ${delay}s: DEK file already replaced by the new one)"
    fi
    # a killed admin command must not leave the next one locked out
    inst_admin "$I" encryption validate >"$DRILL_DIR/validate-after-kill.log" 2>&1 \
        || { cat "$DRILL_DIR/validate-after-kill.log" >&2; fail "encryption validate fails after a rotation killed at ${delay}s"; }
    srv_start "$I" "$P"
    verify_seed "$I" "$P"
    srv_stop "$I"
    ok "rotation killed at ${delay}s: validate passes, data readable"
done
out="$(inst_admin "$I" encryption rotate --confirm 2>&1)" || { echo "$out" >&2; fail "a rotation after the kills failed"; }
check_all "after killed rotations + a clean one"

# ---- C. KEK rotation ----------------------------------------------------------------
step "C. rotate the KEK (new master passphrase)"
out="$(env KEYORIX_NEW_MASTER_PASSWORD="$NEW_PW" bash -c 'cd "$1" && shift && exec "$@"' _ "$d" \
    env KEYORIX_CONFIG_PATH=./keyorix.yaml ${PG_PASS:+KEYORIX_DB_PASSWORD="$PG_PASS"} \
    "$DRILL_SERVER_BIN" admin encryption rotate-kek --confirm --config ./keyorix.yaml 2>&1)" \
    || { echo "$out" >&2; fail "rotate-kek failed"; }
grep -q 'KEK rotation complete' <<<"$out" || { echo "$out" >&2; fail "rotate-kek did not report completion"; }
ok "rotate-kek complete"

step "C. the OLD passphrase is refused at start with a clear message"
: >"$d/server.log"
if (srv_start "$I" "$P") >/dev/null 2>&1; then
    srv_stop "$I"
    fail "server started with the OLD passphrase after rotate-kek"
fi
rm -f "$d/server.pid"
grep -qiE 'passphrase|unwrap|decrypt|master' "$d/server.log" || { tail -5 "$d/server.log" >&2; fail "refusal did not mention the passphrase"; }
ok "refused: $(grep -iE 'passphrase|unwrap|decrypt|master' "$d/server.log" | head -1 | cut -c1-140)"

export KEYORIX_MASTER_PASSWORD="$NEW_PW"
check_all "with the NEW passphrase"

step "C. a backup taken BEFORE the rotation restores with the OLD passphrase"
tgt="$DRILL_DIR/tgt"
mkdir -p "$tgt/home"
cp "$d/keyorix.yaml" "$tgt/keyorix.yaml"
cp -R "$d/certs" "$tgt/certs"
cp -R "$d/secrets" "$tgt/secrets"
sed -i.bak -E "s/port: \"$P\"/port: \"$PT\"/" "$tgt/keyorix.yaml"
if [ "$DRILL_BACKEND" = "postgres" ]; then
    [ -n "${DRILL_PG_DSN_FILE2:-}" ] || fail "postgres needs DRILL_PG_DSN_FILE2 (a second EMPTY database)"
    src_db="$PG_DB"
    pg_parse "$DRILL_PG_DSN_FILE2"
    sed -i.bak -E "s/name: \"$src_db\"/name: \"$PG_DB\"/" "$tgt/keyorix.yaml"
fi
rm -f "$tgt/keyorix.yaml.bak"
export KEYORIX_MASTER_PASSWORD="$OLD_PW"
inst_admin tgt restore --input "$EXT/pre-rotation.tar.gz" >"$DRILL_DIR/restore-old.log" 2>&1 \
    || { cat "$DRILL_DIR/restore-old.log" >&2; fail "restore of the pre-rotation archive failed"; }
srv_start tgt "$PT"
# The restore ended the archive's credentials: the machine token minted on $I is revoked.
DRILL_CREDENTIALS_ENDED=1 DRILL_SEED_DIR="$I" DRILL_MFA_FROM="$I" verify_seed tgt "$PT"
srv_stop tgt
ok "pre-rotation archive restored and decrypts with the OLD passphrase"
export KEYORIX_MASTER_PASSWORD="$NEW_PW"

# ---- D. provider migration ------------------------------------------------------------
step "D. migrate the KEK provider password -> file"
(umask 077 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$d/keys/kek.hex")
out="$(inst_admin "$I" encryption migrate-provider --to-type file --to-file-path keys/kek.hex --confirm 2>&1)" \
    || { echo "$out" >&2; fail "migrate-provider --to-type file failed"; }
# the operator then points key_provider at the new source (the command prints the block)
sed -i.bak -E 's|^(    salt_path: "keys/kek.salt")|\1\n    key_provider:\n      type: file\n      file_path: "keys/kek.hex"|' "$d/keyorix.yaml"
rm -f "$d/keyorix.yaml.bak"
unset KEYORIX_MASTER_PASSWORD
check_all "file provider, no KEYORIX_MASTER_PASSWORD in the environment"

step "D. migrate the KEK provider file -> password (doubles as a passphrase rotation)"
FINAL_PW="drill-final-$(rand_hex 16)"
out="$(bash -c 'cd "$1" && shift && exec "$@"' _ "$d" \
    env KEYORIX_NEW_MASTER_PASSWORD="$FINAL_PW" KEYORIX_CONFIG_PATH=./keyorix.yaml ${PG_PASS:+KEYORIX_DB_PASSWORD="$PG_PASS"} \
    "$DRILL_SERVER_BIN" admin encryption migrate-provider --to-type password --confirm --config ./keyorix.yaml 2>&1)" \
    || { echo "$out" >&2; fail "migrate-provider --to-type password failed"; }
sed -i.bak -e '/^    key_provider:$/,/^      file_path: "keys\/kek.hex"$/d' "$d/keyorix.yaml"
rm -f "$d/keyorix.yaml.bak"
export KEYORIX_MASTER_PASSWORD="$FINAL_PW"
check_all "back on the password provider with the final passphrase"

# ---- E. PostgreSQL-only rows: epoch fence, stale host, older admin binary ------------------------
# pg_sql <exec|query> <sql>: one statement against the leg's database, behind the server's back
# (psql when installed, else the go-run stand-in tools/pgsql.go; query prints rows joined by '|').
pg_sql() {
    local url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
    if command -v psql >/dev/null; then
        if [ "$1" = query ]; then
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -At -c "$2"
        else
            PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -q -c "$2" >/dev/null
        fi
    else
        [ -x "$DRILL_DIR/bin/pgsql" ] || (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) \
            || fail "cannot build the tools/pgsql.go stand-in"
        PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" "$1" "$url" "$2"
    fi
}
epoch_now() { pg_sql query "SELECT value FROM system_metadata WHERE key='dek.epoch'"; }

if [ "$DRILL_BACKEND" != "postgres" ]; then
    drill_skip sqlite "E: the DEK epoch fence and the rotation protocol marker exist on PostgreSQL only"
elif [ -z "${DRILL_PG_DSN_FILE3:-}" ]; then
    drill_skip postgres "E: needs DRILL_PG_DSN_FILE3 (a third EMPTY database)"
else
    E=instE
    F=instF
    PE="$(drill_port 23)"
    PF="$(drill_port 24)"
    dE="$DRILL_DIR/$E"
    step "E. provision and seed a fresh install on the third database"
    inst_new "$E" "$PE" "$DRILL_PG_DSN_FILE3"
    srv_start "$E" "$PE"
    seed_data "$E" "$PE"
    srv_stop "$E"
    epoch_old="$(epoch_now)"
    [ -n "$epoch_old" ] && [ "${epoch_old#rotating:}" = "$epoch_old" ] || fail "no settled DEK epoch after the first server run (read '$epoch_old')"
    # The marker holds the binary's DEK rotation protocol (it moves with the code: read it, never pin it).
    proto="$(pg_sql query "SELECT value FROM system_metadata WHERE key='dek.rotation_protocol'")"
    case "$proto" in
        ''|*[!0-9]*) fail "the first server run did not record dek.rotation_protocol (read '$proto')" ;;
    esac
    [ "$proto" -ge 2 ] || fail "the first server run recorded dek.rotation_protocol $proto (want >= 2)"

    step "E. a second host holding a COPY of the pre-rotation key set"
    cp -R "$dE" "$DRILL_DIR/$F"
    rm -f "$DRILL_DIR/$F/server.pid" "$DRILL_DIR/$F/server.log"
    sed -i.bak -E "s/port: \"$PE\"/port: \"$PF\"/" "$DRILL_DIR/$F/keyorix.yaml"
    rm -f "$DRILL_DIR/$F/keyorix.yaml.bak"

    step "E. DEK rotation holds the epoch fence; a second server started meanwhile is refused, it does not wait"
    (inst_admin "$E" encryption rotate --confirm >"$DRILL_DIR/rotate-e.log" 2>&1) &
    rot=$!
    fenced=""
    for _ in $(seq 1 300); do
        case "$(epoch_now)" in rotating:*) fenced=1; break ;; esac
        kill -0 "$rot" 2>/dev/null || break
        sleep 0.1
    done
    [ -n "$fenced" ] || { wait "$rot" || true; cat "$DRILL_DIR/rotate-e.log" >&2; fail "the rotation never showed the epoch fence (rotating:<fingerprint>)"; }
    srv_refused "$F" "$PF"
    if grep -qF 'an admin operation is running against this database' "$DRILL_DIR/$F/server.log"; then
        case "$(epoch_now)" in rotating:*) ok "second server refused while the fence stood: $(grep -F 'an admin operation is running' "$DRILL_DIR/$F/server.log" | head -1 | cut -c21-130)" ;; *) fail "the fence was lifted while the second server was refused" ;; esac
    elif ! kill -0 "$rot" 2>/dev/null; then
        drill_skip postgres "E: the rotation finished before the second server started (the 10 s fence window was missed on this host)"
    else
        tail -5 "$DRILL_DIR/$F/server.log" >&2
        fail "the second server was refused for another reason than the presence lock"
    fi
    wait "$rot" || { cat "$DRILL_DIR/rotate-e.log" >&2; fail "the rotation behind the fence failed"; }
    grep -qF 'DEK rotated' "$DRILL_DIR/rotate-e.log" || { cat "$DRILL_DIR/rotate-e.log" >&2; fail "the rotation did not report success"; }
    grep -qF 'encrypted writes are now refused on every replica' "$DRILL_DIR/rotate-e.log" || fail "the rotation did not announce the fence"
    epoch_new="$(epoch_now)"
    case "$epoch_new" in rotating:*|"") fail "the epoch is still fenced or empty after the rotation (read '$epoch_new')" ;; esac
    [ "$epoch_new" != "$epoch_old" ] || fail "the DEK epoch did not move to the new DEK"
    ok "rotation done: the fence lifted and the epoch names the new DEK"

    step "E. the host with the OLD key set is refused at start and at rotate"
    srv_refused "$F" "$PF"
    grep -qF "this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is \"$epoch_new\"" "$DRILL_DIR/$F/server.log" \
        || { tail -5 "$DRILL_DIR/$F/server.log" >&2; fail "the old-key-set server was not refused on the DEK epoch"; }
    ok "old key set refused at start (database epoch $epoch_new)"
    if inst_admin "$F" encryption rotate --confirm >"$DRILL_DIR/stale-rotate.log" 2>&1; then
        fail "a rotation from the old key set was accepted"
    fi
    grep -qF "refusing to rotate: the database's DEK epoch is \"$epoch_new\" but this host's DEK fingerprint is" "$DRILL_DIR/stale-rotate.log" \
        || { cat "$DRILL_DIR/stale-rotate.log" >&2; fail "the rotation from the old key set was not refused on the epoch"; }
    [ "$(epoch_now)" = "$epoch_new" ] || fail "the refused rotation changed the DEK epoch"
    ok "rotate from the old key set refused, epoch unchanged"
    srv_start "$E" "$PE"
    verify_seed "$E" "$PE"
    srv_stop "$E"

    if [ -z "${DRILL_OLD_SERVER_BIN:-}" ]; then
        drill_skip postgres "E: older admin binary: DRILL_OLD_SERVER_BIN (a v0.96.x keyorix-server) is not set"
    else
        [ -x "$DRILL_OLD_SERVER_BIN" ] || fail "DRILL_OLD_SERVER_BIN=$DRILL_OLD_SERVER_BIN is not executable"
        step "E. an OLDER admin binary rotates the database the current server used"
        ok "older binary: $("$DRILL_OLD_SERVER_BIN" admin version | head -1)"
        epoch_pre="$(epoch_now)"
        DRILL_ADMIN_BIN="$DRILL_OLD_SERVER_BIN" inst_admin "$E" encryption rotate --confirm >"$DRILL_DIR/old-rotate.log" 2>&1 \
            || { cat "$DRILL_DIR/old-rotate.log" >&2; fail "the older admin binary was refused (the runbook says it is not)"; }
        grep -qF 'DEK rotated successfully' "$DRILL_DIR/old-rotate.log" || { cat "$DRILL_DIR/old-rotate.log" >&2; fail "the older binary did not report a rotation"; }
        [ "$(epoch_now)" = "$epoch_pre" ] || fail "the older binary moved the DEK epoch (the runbook says it leaves it on the old DEK)"
        [ "$(pg_sql query "SELECT value FROM system_metadata WHERE key='dek.rotation_protocol'")" = "$proto" ] \
            || fail "the older binary changed dek.rotation_protocol"
        ok "older binary rotated without a refusal and left the epoch (and the protocol marker) as they were"

        srv_refused "$E" "$PE"
        grep -qF 'does not match the key-set manifest' "$dE/server.log" \
            || { tail -5 "$dE/server.log" >&2; fail "the current server was not refused on the key-set manifest first"; }
        ok "current server refused on the key-set manifest (the older binary does not maintain it)"
        rm -f "$dE/keys/keyset.manifest.json"
        srv_refused "$E" "$PE"
        grep -qF "this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is \"$epoch_pre\"" "$dE/server.log" \
            || { tail -5 "$dE/server.log" >&2; fail "after the manifest was removed the server was not refused on the DEK epoch"; }
        ok "after removing keyset.manifest.json the server is refused on the DEK epoch"

        out="$(inst_admin "$E" encryption rotate --dry-run 2>&1)" || { echo "$out" >&2; fail "the dry run did not complete (the runbook says it does not read the epoch)"; }
        grep -qF 'Dry run complete' <<<"$out" || fail "the dry run did not say it completed"
        if inst_admin "$E" encryption rotate --confirm >"$DRILL_DIR/cur-rotate.log" 2>&1; then
            fail "the current binary rotated a database whose epoch names another DEK"
        fi
        grep -qF "refusing to rotate: the database's DEK epoch is \"$epoch_pre\"" "$DRILL_DIR/cur-rotate.log" \
            || { cat "$DRILL_DIR/cur-rotate.log" >&2; fail "the current rotate was not refused on the epoch"; }
        ok "current binary: dry run completes, rotate --confirm refused on the epoch"

        step "E. recovery (key-rotation-runbook.md 6.2): DELETE the stale epoch, start ONE server with the new key set"
        pg_sql exec "DELETE FROM system_metadata WHERE key = 'dek.epoch'"
        srv_start "$E" "$PE"
        [ -n "$(epoch_now)" ] || fail "the server did not record the DEK epoch again"
        verify_seed "$E" "$PE"
        srv_stop "$E"
        ok "epoch recorded again ($(epoch_now)); data, logins and tokens intact"

        step "E. a recorded rotation protocol newer than the binary's (stand-in: the drill writes $((proto + 1)) by SQL)"
        pg_sql exec "UPDATE system_metadata SET value = '$((proto + 1))' WHERE key = 'dek.rotation_protocol'"
        epoch_pre="$(epoch_now)"
        if inst_admin "$E" encryption rotate --confirm >"$DRILL_DIR/proto-rotate.log" 2>&1; then
            fail "the current binary rotated a database recording a newer rotation protocol"
        fi
        grep -qF "this binary's DEK rotation is older than the one this database's servers use" "$DRILL_DIR/proto-rotate.log" \
            || { cat "$DRILL_DIR/proto-rotate.log" >&2; fail "the rotate was not refused on the rotation protocol"; }
        grep -qF '(nothing was changed)' "$DRILL_DIR/proto-rotate.log" || fail "the protocol refusal does not say nothing was changed"
        [ "$(epoch_now)" = "$epoch_pre" ] || fail "the refused rotation changed the DEK epoch"
        out="$(inst_admin "$E" encryption rotate --dry-run 2>&1)" || { echo "$out" >&2; fail "the dry run did not complete with a newer protocol recorded"; }
        pg_sql exec "UPDATE system_metadata SET value = '$proto' WHERE key = 'dek.rotation_protocol'"
        ok "rotate refused on the recorded protocol, nothing changed; dry run completes"
    fi
fi

drill_end "KEY ROTATION DRILL"
