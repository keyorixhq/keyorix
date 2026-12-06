#!/usr/bin/env bash
# scripts/pg-migration-proof/multireplica.sh -- two server replicas on ONE PostgreSQL database
# (R1.11, docs/operations/pg-pilot-proof.md "Several replicas on one database").
#
# Real binaries, no container: two keyorix-server processes on different loopback ports, each with
# its own key directory (a copy of the first one's, as a second host would have), one database.
#   1. a secret written through A reads through B, and the other way; the audit chain verifies on both
#   2. DEK rotation and rotate-kek are refused while either replica runs (with and without --force)
#   3. DEK rotation on A with both stopped; B on its old key set is refused at start (the DEK epoch),
#      with only dek.key copied (no manifest) it is refused too; with the whole key set it serves the
#      same data; the audit chain is VALID on both
#   4. rotate-kek on A (both stopped), the new key set to B, both serve and verify
#   5. B started on the pre-rotate-kek key files with the old passphrase (a replica that missed
#      rotate-kek, issue #4992) is refused at start by the KEK epoch fence and writes no audit
#      checkpoint or verification state; audit verify --full on A stays VALID. Either one failing
#      fails the walk (it was a FINDING row before the fence existed). Run last all the same: a
#      regression leaves the chain BROKEN.
#
# Usage: KEYORIX_TEST_PG_DSN=<url of an EMPTY database> DRILL_SERVER_BIN=... DRILL_CLI_BIN=... \
#        scripts/pg-migration-proof/multireplica.sh
# The DSN is read from KEYORIX_TEST_PG_DSN only (walk-lib.sh). Run it as ONE job (spawn.sh --ttl): the
# replicas are children of this script and are stopped by it. The last line is
# `PG MULTIREPLICA WALK PASSED` or the first failed step.
# shellcheck disable=SC2034,SC2016  # DRILL_* are read by lib.sh; the bash -c bodies are meant to be single-quoted
set -euo pipefail
shopt -s inherit_errexit
# shellcheck source=../drills/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../drills/lib.sh"
# shellcheck source=walk-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/walk-lib.sh"

walk_pg_begin multireplica

A=a
B=b
PA="$(drill_port 41)"
PB="$(drill_port 42)"
# B's CLI session and API reads use A's admin (one database, one MFA secret)
DRILL_MFA_FROM="$A"
DRILL_SEED_DIR="$A"
OLD_PW="$KEYORIX_MASTER_PASSWORD"
NEW_PW="multireplica-kek-$(rand_hex 16)"

# lock_database <name>: key_dir_lock: database (the multi-replica mode, SELF_HOSTING.md).
lock_database() {
    (cd "$DRILL_DIR/$1" && sed -i.bak -E 's|^(    salt_path: "keys/kek.salt")$|\1\n    key_dir_lock: database|' keyorix.yaml && rm -f keyorix.yaml.bak \
        && grep -q 'key_dir_lock: database' keyorix.yaml) || fail "cannot set key_dir_lock on $1"
}

step "setup: instance $A on port $PA (config, keys, schema), key_dir_lock: database"
inst_new "$A" "$PA"
lock_database "$A"
step "setup: instance $B is a copy of $A's directory (what a second host gets: config, certificate, key set), port $PB"
cp -Rp "$DRILL_DIR/$A" "$DRILL_DIR/$B"
(cd "$DRILL_DIR/$B" && sed -i.bak -E "s/port: \"$PA\"/port: \"$PB\"/" keyorix.yaml && rm -f keyorix.yaml.bak && rm -rf home && mkdir home) \
    || fail "cannot set up $B"

step "1. two replicas on one database: write through A, read through B, and back"
srv_start "$A" "$PA"
seed_data "$A" "$PA"
srv_start "$B" "$PB"
rec 1.1 PASS "both replicas healthy on one database (A $PA, B $PB), data seeded through A"
verify_seed "$B" "$PB"
rec 1.2 PASS "through B: admin MFA login, 3 secrets decrypt to the values written through A (secret 1 at its 3rd version), versions, share, machine token"
(umask 077 && printf 'written-through-b-%s' "$(rand_hex 6)" >"$DRILL_DIR/$B/val.b")
out="$(cli "$B" "$PB" secret create --name via-replica-b --from-file ./val.b --project 1 --environment 1)" || fail "secret create through B failed"
SID="$(awk '/^ID:/ {print $2; exit}' <<<"$out")"
got="$(cli "$A" "$PA" secret get --id "$SID" --show-value)" || fail "secret get through A failed"
grep -qF "$(cat "$DRILL_DIR/$B/val.b")" <<<"$got" || fail "secret $SID written through B does not read through A"
rec 1.3 PASS "a secret written through B (id $SID) reads through A"
for r in "$A:$PA" "$B:$PB"; do
    out="$(cli "${r%%:*}" "${r##*:}" audit verify --full)" || fail "audit verify --full failed on ${r%%:*}: $out"
    grep -q 'Audit chain: VALID' <<<"$out" || fail "audit chain not VALID on ${r%%:*}: $out"
done
rec 1.4 PASS "keyorix audit verify --full: VALID through A and through B"

step "2. key operations are refused while a replica runs"
rc=0
out="$DRILL_DIR/r2.1"
inst_admin "$A" encryption rotate --confirm >"$out" 2>&1 || rc=$?
refused 2.1 "DEK rotation on A while A and B run" "appears to be using this database" "$rc" "$out"
rc=0
out="$DRILL_DIR/r2.2"
inst_admin "$A" encryption rotate --confirm --force >"$out" 2>&1 || rc=$?
refused 2.2 "the same with --force" "--force cannot override it with storage.encryption.key_dir_lock: database" "$rc" "$out"
rc=0
out="$DRILL_DIR/r2.3"
env KEYORIX_NEW_MASTER_PASSWORD="$NEW_PW" bash -c 'cd "$1" && shift && exec "$@"' _ "$DRILL_DIR/$A" \
    env KEYORIX_CONFIG_PATH=./keyorix.yaml KEYORIX_DB_PASSWORD="$PG_PASS" \
    "$DRILL_SERVER_BIN" admin encryption rotate-kek --confirm --config ./keyorix.yaml >"$out" 2>&1 || rc=$?
refused 2.3 "rotate-kek on A while A and B run" "appears to be using this database|another process holds" "$rc" "$out"
srv_stop "$A"
rc=0
out="$DRILL_DIR/r2.4"
inst_admin "$A" encryption rotate --confirm >"$out" 2>&1 || rc=$?
refused 2.4 "DEK rotation on A with A stopped and B still running" "appears to be using this database" "$rc" "$out"
out="$(cli "$B" "$PB" secret get --id 1 --show-value)" || fail "B stopped serving while A was down"
rec 2.5 PASS "B kept serving (secret 1 reads) while A was stopped and a rotation was refused"
srv_stop "$B"

step "3. DEK rotation on A with both replicas stopped; B on its old key set"
inst_admin "$A" encryption rotate --dry-run >"$DRILL_DIR/r3.dry" 2>&1 || { cat "$DRILL_DIR/r3.dry" >&2; fail "rotate --dry-run failed"; }
rec 3.1 PASS "admin encryption rotate --dry-run"
inst_admin "$A" encryption rotate --confirm >"$DRILL_DIR/r3.rot" 2>&1 || { cat "$DRILL_DIR/r3.rot" >&2; fail "rotate --confirm failed"; }
rec 3.2 PASS "admin encryption rotate --confirm on A: $(first_line "$DRILL_DIR/r3.rot" 'DEK rotation|Rotating DEK|rotated|re-encrypted' | cut -c1-200)"
ls "$DRILL_DIR/$A/keys" >"$DRILL_DIR/keys.a" && ls "$DRILL_DIR/$B/keys" >"$DRILL_DIR/keys.b"
cmp -s "$DRILL_DIR/$A/keys/dek.key" "$DRILL_DIR/$B/keys/dek.key" && fail "A's dek.key did not change"
rec 3.3 PASS "A's dek.key changed; B's directory still holds the old key set (files: $(tr '\n' ' ' <"$DRILL_DIR/keys.b"))"
rc=0
srv_try "$B" "$PB" "$DRILL_SERVER_BIN" || rc=$?
if [ "$rc" = 0 ] && grep -q "not the DEK the database is encrypted under" "$DRILL_DIR/$B/try.log"; then
    rec 3.4 PASS "B started on the old key set: refused: $(first_line "$DRILL_DIR/$B/try.log" 'not the DEK the database is encrypted under')"
else
    rec 3.4 FAIL "B on the old key set was not refused with the DEK-epoch message (rc=$rc): $(tail -3 "$DRILL_DIR/$B/try.log")"
fi
rc=0
inst_admin "$B" verify-audit >"$DRILL_DIR/r3.5" 2>&1 || rc=$?
if grep -qE '^Verdict: VALID$' "$DRILL_DIR/r3.5"; then
    rec 3.5 PASS "admin verify-audit from B's old key directory: VALID (the audit chain does not depend on the DEK)"
else
    rec 3.5 FAIL "admin verify-audit from B's old key directory exit $rc: $(head -c 300 "$DRILL_DIR/r3.5")"
fi
# only dek.key copied: the runbook says never do this
cp -p "$DRILL_DIR/$A/keys/dek.key" "$DRILL_DIR/$B/keys/dek.key"
rc=0
srv_try "$B" "$PB" "$DRILL_SERVER_BIN" || rc=$?
if [ "$rc" = 0 ] && grep -q "key-set manifest" "$DRILL_DIR/$B/try.log"; then
    rec 3.6 PASS "B with the new dek.key but the old keyset.manifest.json: refused: $(first_line "$DRILL_DIR/$B/try.log" 'key-set manifest')"
else
    rec 3.6 FAIL "B with dek.key copied alone (rc=$rc): $(tail -3 "$DRILL_DIR/$B/try.log")"
fi
# the whole key set
cp -p "$DRILL_DIR/$A/keys/"* "$DRILL_DIR/$B/keys/"
srv_start "$A" "$PA"
srv_start "$B" "$PB"
rec 3.7 PASS "the whole key directory copied to B: both replicas start"
verify_seed "$B" "$PB"
verify_seed "$A" "$PA"
got="$(cli "$A" "$PA" secret get --id "$SID" --show-value)" || fail "secret via-b unreadable on A after the rotation"
grep -qF "$(cat "$DRILL_DIR/$B/val.b")" <<<"$got" || fail "the secret written through B before the rotation is wrong on A"
got="$(cli "$B" "$PB" secret get --id "$SID" --show-value)" || fail "secret via-b unreadable on B after the rotation"
grep -qF "$(cat "$DRILL_DIR/$B/val.b")" <<<"$got" || fail "the secret written through B before the rotation is wrong on B"
rec 3.8 PASS "after the rotation both replicas read every seeded secret and the one written through B before it"
(umask 077 && printf 'written-through-a-after-rotation-%s' "$(rand_hex 6)" >"$DRILL_DIR/$A/val.a2")
out="$(cli "$A" "$PA" secret create --name after-dek-rotation --from-file ./val.a2 --project 1 --environment 1)" || fail "secret create through A after the rotation failed"
SID2="$(awk '/^ID:/ {print $2; exit}' <<<"$out")"
got="$(cli "$B" "$PB" secret get --id "$SID2" --show-value)" || fail "secret written after the rotation does not read through B"
grep -qF "$(cat "$DRILL_DIR/$A/val.a2")" <<<"$got" || fail "wrong value through B"
rec 3.9 PASS "a secret written through A under the new DEK (id $SID2) reads through B"
for r in "$A:$PA" "$B:$PB"; do
    out="$(cli "${r%%:*}" "${r##*:}" audit verify --full)" || fail "audit verify --full failed on ${r%%:*}: $out"
    grep -q 'Audit chain: VALID' <<<"$out" || fail "audit chain not VALID on ${r%%:*}: $out"
done
rec 3.10 PASS "keyorix audit verify --full: VALID through A and through B after the DEK rotation"

step "4. rotate-kek on A; B on the old key files and the old passphrase; then the new set"
srv_stop "$A"
srv_stop "$B"
out="$DRILL_DIR/r4.rot"
env KEYORIX_NEW_MASTER_PASSWORD="$NEW_PW" bash -c 'cd "$1" && shift && exec "$@"' _ "$DRILL_DIR/$A" \
    env KEYORIX_CONFIG_PATH=./keyorix.yaml KEYORIX_DB_PASSWORD="$PG_PASS" \
    "$DRILL_SERVER_BIN" admin encryption rotate-kek --confirm --config ./keyorix.yaml >"$out" 2>&1 || { cat "$out" >&2; fail "rotate-kek failed"; }
grep -q 'KEK rotation complete' "$out" || { cat "$out" >&2; fail "rotate-kek did not report completion"; }
rec 4.1 PASS "admin encryption rotate-kek --confirm on A (both stopped): KEK rotation complete"
mkdir -p "$DRILL_DIR/keys.pre-kek" && cp -p "$DRILL_DIR/$B/keys/"* "$DRILL_DIR/keys.pre-kek/"
cp -p "$DRILL_DIR/$A/keys/"* "$DRILL_DIR/$B/keys/"
export KEYORIX_MASTER_PASSWORD="$NEW_PW"
srv_start "$A" "$PA"
srv_start "$B" "$PB"
rec 4.3 PASS "both replicas start on the new key set with the new passphrase"
verify_seed "$A" "$PA"
verify_seed "$B" "$PB"
rec 4.4 PASS "both replicas read every seeded secret after rotate-kek"
for r in "$A:$PA" "$B:$PB"; do
    out="$(cli "${r%%:*}" "${r##*:}" audit verify --full)" || fail "audit verify --full failed on ${r%%:*}: $out"
    grep -q 'Audit chain: VALID' <<<"$out" || fail "audit chain not VALID on ${r%%:*}: $out"
done
rec 4.5 PASS "keyorix audit verify --full: VALID through A and through B after rotate-kek"
srv_stop "$A"
srv_stop "$B"
verify_audit "$A"
verify_audit "$B"
rec 4.6 PASS "admin verify-audit with both replicas stopped: VALID from A's and from B's directory"

step "5. a replica that missed rotate-kek: the pre-rotate-kek key files and the OLD passphrase are refused at start"
cp -p "$DRILL_DIR/keys.pre-kek/"* "$DRILL_DIR/$B/keys/"
rc=0
KEYORIX_MASTER_PASSWORD="$OLD_PW" SRV_TRY_LINGER_FOR='Audit rolling verification|Audit checkpoint written|Audit-checkpoint error|discontinuity' \
    srv_try "$B" "$PB" "$DRILL_SERVER_BIN" || rc=$?
echo "NOTE B's audit lines while it ran on the old key files: $(grep -E 'Audit|audit' "$DRILL_DIR/$B/try.log" | grep -vE 'durability|scheduler enabled' | cut -c1-200 | tr '\n' '|')"
# The KEK epoch fence (#4992): B must exit at start with a refusal that names rotate-kek and the key
# files to copy, before its first audit-checkpoint tick could re-sign the verification state.
if [ "$rc" != 0 ]; then
    rec 5.1 FAIL "B on the old key files with the old passphrase was NOT refused: it started and served (#4992 regressed)"
elif ! grep -q 'rotate-kek' "$DRILL_DIR/$B/try.log" || ! grep -q 'kek.salt' "$DRILL_DIR/$B/try.log"; then
    rec 5.1 FAIL "B exited, but not with the KEK epoch refusal (want rotate-kek and kek.salt named): $(tail -2 "$DRILL_DIR/$B/try.log" | cut -c1-300 | tr '\n' ' ')"
elif grep -qE 'Audit checkpoint written|Audit rolling verification' "$DRILL_DIR/$B/try.log"; then
    rec 5.1 FAIL "B was refused only after it wrote audit checkpoint or verification state"
else
    rec 5.1 PASS "B on the old key files with the old passphrase: refused at start, no audit write: $(grep -m1 'rotate-kek' "$DRILL_DIR/$B/try.log" | cut -c1-300)"
fi
cp -p "$DRILL_DIR/$A/keys/"* "$DRILL_DIR/$B/keys/"
srv_start "$A" "$PA"
rc=0
cli "$A" "$PA" audit verify --full >"$DRILL_DIR/r5.2" 2>&1 || rc=$?
if [ "$rc" = 0 ] && grep -q 'Audit chain: VALID' "$DRILL_DIR/r5.2"; then
    rec 5.2 PASS "audit verify --full on A afterwards: VALID"
else
    rec 5.2 FAIL "(#4992) audit verify --full on A afterwards (exit $rc): $(grep -m1 -E 'Audit chain:|reason:|Error' "$DRILL_DIR/r5.2" | cut -c1-120) / $(grep -m1 'reason:' "$DRILL_DIR/r5.2" | cut -c1-260)"
fi
srv_stop "$A"

walk_end "PG MULTIREPLICA WALK"
