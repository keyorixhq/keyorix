#!/usr/bin/env bash
# scripts/pg-migration-proof/older-binary.sh -- an OLDER release against a database the current
# schema has been applied to (R1.11, docs/operations/pg-pilot-proof.md "An older binary against the
# migrated database"). It must refuse, not corrupt.
#
# Real binaries on one PostgreSQL database:
#   1. the current binary provisions the install (config, keys, schema, seeded data), then stops;
#   2. the older server (MR_OLD_SERVER_BIN, for example the v0.96.3 release binary) is started against
#      it with a config it accepts: it must exit with the schema-epoch refusal, and a fingerprint of
#      the database (schema rows, every audit event with its hash, secret versions, users) must be
#      identical before and after;
#   3. the older admin commands `migrate`, `verify-audit` and `encryption rotate --dry-run` run against
#      the same database: each is recorded (exit status, last lines) and the fingerprint is compared
#      after each;
#   4. the current binary starts again: every seeded secret reads and the audit chain is VALID;
#   5. last, because it changes the database: the older admin binary's `encryption rotate --confirm`
#      (key-rotation-runbook.md: "never rotate with an N-1 admin binary"), and what the current
#      binary does with the result. A KNOWN row is a result the runbook already documents (v0.96.x cannot be changed).
#
# Usage: KEYORIX_TEST_PG_DSN=<url of an EMPTY database> DRILL_SERVER_BIN=... DRILL_CLI_BIN=... \
#        MR_OLD_SERVER_BIN=<older keyorix-server> scripts/pg-migration-proof/older-binary.sh
# Run it as ONE job (spawn.sh --ttl). The last line is `PG OLDER BINARY WALK PASSED`.
# shellcheck disable=SC2034,SC2016  # DRILL_* are read by lib.sh
set -euo pipefail
shopt -s inherit_errexit
# shellcheck source=../drills/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../drills/lib.sh"
# shellcheck source=walk-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/walk-lib.sh"

: "${MR_OLD_SERVER_BIN:?set MR_OLD_SERVER_BIN to the older keyorix-server binary}"
[ -x "$MR_OLD_SERVER_BIN" ] || fail "MR_OLD_SERVER_BIN=$MR_OLD_SERVER_BIN is not executable"
walk_pg_begin older-binary

I=cur
OLD=old
PI="$(drill_port 44)"
POLD="$(drill_port 45)"
OLD_VERSION="$("$MR_OLD_SERVER_BIN" --version | head -1)"

step "1. provision with the current binary: config, keys, schema, seeded data"
inst_new "$I" "$PI"
srv_start "$I" "$PI"
seed_data "$I" "$PI"
srv_stop "$I"
verify_audit "$I"
q "SELECT key||'='||left(value,40) FROM system_metadata WHERE key IN ('schema_epoch','schema_min_compatible_epoch') ORDER BY key" >"$DRILL_DIR/epochs.txt"
rec 1.1 PASS "current binary provisioned the install; schema rows: $(tr '\n' ' ' <"$DRILL_DIR/epochs.txt")"

step "2. the older server ($OLD_VERSION) against that database"
# the older config parser does not know every key of the current one (key_dir_lock, ...): the
# instance is a copy of the current one with the keys the older binary rejects removed, so that what
# stops it is the schema check and not its config reader
cp -Rp "$DRILL_DIR/$I" "$DRILL_DIR/$OLD"
(cd "$DRILL_DIR/$OLD" && rm -f server.pid && sed -i.bak -E -e "s/port: \"$PI\"/port: \"$POLD\"/" -e '/key_dir_lock:/d' keyorix.yaml && rm -f keyorix.yaml.bak) \
    || fail "cannot set up the older-binary instance"
snapshot >"$DRILL_DIR/snap.before"
rc=0
srv_try "$OLD" "$POLD" "$MR_OLD_SERVER_BIN" || rc=$?
if [ "$rc" = 0 ] && grep -q "Refusing to start" "$DRILL_DIR/$OLD/try.log"; then
    rec 2.1 PASS "$OLD_VERSION server refused to start: $(first_line "$DRILL_DIR/$OLD/try.log" 'Refusing to start' | sed -E 's/^[0-9/: ]+//')"
else
    rec 2.1 FAIL "the older server was not refused (rc=$rc): $(tail -3 "$DRILL_DIR/$OLD/try.log")"
fi
snapshot >"$DRILL_DIR/snap.after"
if cmp -s "$DRILL_DIR/snap.before" "$DRILL_DIR/snap.after"; then
    rec 2.2 PASS "database fingerprint identical before and after the refused start (schema rows, audit events with hashes, secret versions, users)"
else
    diff "$DRILL_DIR/snap.before" "$DRILL_DIR/snap.after" >&2 || true
    rec 2.2 FAIL "the older server changed the database"
fi

step "3. the older admin commands against the same database"
n=0
for cmd in "migrate" "verify-audit" "encryption rotate --dry-run"; do
    n=$((n + 1))
    id="3.$n"
    rc=0
    # shellcheck disable=SC2086
    DRILL_ADMIN_BIN="$MR_OLD_SERVER_BIN" inst_admin "$OLD" $cmd >"$DRILL_DIR/cmd.out" 2>&1 || rc=$?
    snapshot >"$DRILL_DIR/snap.after-cmd"
    if cmp -s "$DRILL_DIR/snap.before" "$DRILL_DIR/snap.after-cmd"; then
        rec "$id" PASS "older admin '$cmd': exit $rc, database fingerprint unchanged; last lines: $(tail -2 "$DRILL_DIR/cmd.out" | cut -c1-300 | tr '\n' ' ')"
    else
        diff "$DRILL_DIR/snap.before" "$DRILL_DIR/snap.after-cmd" >&2 || true
        rec "$id" FAIL "older admin '$cmd' (exit $rc) changed the database"
        cp "$DRILL_DIR/snap.after-cmd" "$DRILL_DIR/snap.before"
    fi
done

step "4. the current binary afterwards"
srv_start "$I" "$PI"
verify_seed "$I" "$PI"
out="$(cli "$I" "$PI" audit verify --full)" || fail "audit verify --full failed after the older binary ran: $out"
grep -q 'Audit chain: VALID' <<<"$out" || fail "audit chain not VALID after the older binary ran: $out"
rec 4.1 PASS "current binary: every seeded secret reads, audit chain VALID"
srv_stop "$I"

step "5. LAST, it changes the database: the older admin binary's DEK rotation (encryption rotate --confirm)"
# docs/operator/key-rotation-runbook.md: "Never rotate with an N-1 admin binary". What the database and
# the current binary do about it, recorded rather than assumed. Nothing runs after this step.
snapshot >"$DRILL_DIR/snap.before-rotate"
rc=0
DRILL_ADMIN_BIN="$MR_OLD_SERVER_BIN" inst_admin "$OLD" encryption rotate --confirm >"$DRILL_DIR/old-rotate.out" 2>&1 || rc=$?
snapshot >"$DRILL_DIR/snap.after-rotate"
if cmp -s "$DRILL_DIR/snap.before-rotate" "$DRILL_DIR/snap.after-rotate"; then
    rec 5.1 PASS "older admin 'encryption rotate --confirm': exit $rc, refused, database unchanged: $(tail -2 "$DRILL_DIR/old-rotate.out" | cut -c1-300 | tr '\n' ' ')"
else
    rec 5.1 KNOWN "older admin 'encryption rotate --confirm' was NOT refused (exit $rc): it re-encrypted the database without recording the DEK epoch (documented, key-rotation-runbook.md section 2 step 7: v0.96.x does not read dek.rotation_protocol, this rule is its only protection): $(tail -2 "$DRILL_DIR/old-rotate.out" | cut -c1-200 | tr '\n' ' ')"
    # the current binary on the key set the older binary wrote (the OLD instance directory)
    rc=0
    srv_try "$OLD" "$POLD" "$DRILL_SERVER_BIN" || rc=$?
    # the older binary writes dek.key but not keyset.manifest.json: the manifest check refuses first
    # (the DEK epoch would refuse a manifest-less set as well)
    if [ "$rc" = 0 ] && grep -qE "not the DEK the database is encrypted under|key-set manifest" "$DRILL_DIR/$OLD/try.log"; then
        rec 5.2 PASS "current binary on the key set the older binary wrote: refused at start: $(first_line "$DRILL_DIR/$OLD/try.log" 'not the DEK the database is encrypted under|key-set manifest' | sed -E 's/^[0-9/: ]+//' | cut -c1-200)"
    else
        rec 5.2 KNOWN "current binary on the key set the older binary wrote (rc=$rc): $(tail -2 "$DRILL_DIR/$OLD/try.log" | cut -c1-250 | tr '\n' ' ')"
    fi
    # the current binary on the key set it had before (the epoch row still names that DEK)
    srv_start "$I" "$PI"
    rc=0
    cli "$I" "$PI" secret get --id 1 --show-value >"$DRILL_DIR/old-rotate.read" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && grep -qF "$(cat "$DRILL_DIR/$I/expect.secret1")" "$DRILL_DIR/old-rotate.read"; then
        rec 5.3 PASS "current binary on its own (pre-rotation) key set still reads secret 1"
    else
        rec 5.3 KNOWN "current binary on its own (pre-rotation) key set starts (the epoch row still names its DEK) but cannot read secret 1 (exit $rc): $(tail -1 "$DRILL_DIR/old-rotate.read" | cut -c1-200)"
    fi
    srv_stop "$I"
fi

walk_end "PG OLDER BINARY WALK"
