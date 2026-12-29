#!/usr/bin/env bash
# scripts/drills/kek-archive.sh -- an archive taken BEFORE `rotate-kek`, restored AFTER it
# (PILOT-PG-DRILLS-NOV-1 item 5; answers the last "[CONFIRM by test]" of
# docs/security/incident-response-plan.md section 8.1).
#
# The backup manifest is signed with a key derived from the KEK (HKDF over the KEK, design-b3-backup-v2.md
# 5.2), and `admin restore` unwraps that KEK from the ARCHIVE'S OWN key files with the passphrase it is
# given. So an archive is bound to the passphrase that was current when it was taken; rotate-kek does not
# invalidate it, it leaves it needing the OLD passphrase. This drill rotates the KEK on a seeded
# instance and restores both archives, in place (the rotated host, same config and key paths):
#   A. B0 (before rotate-kek) with the NEW passphrase: refused at the unwrap; nothing changed;
#   B. B0 with the OLD passphrase, no --allow-rollback: refused as a rollback (the host's audit trail is
#      ahead); nothing changed;
#   C. B0 with the OLD passphrase and --allow-rollback: restored, manifest verified, verify-audit VALID,
#      the override audited; the host is back on the OLD key set: the OLD passphrase starts the server,
#      the NEW one is refused, the write made after the archive is gone;
#   D. B1 (after rotate-kek): refused with the OLD passphrase, restored with the NEW one; the NEW
#      passphrase starts the server again, the OLD one is refused, the later write is back.
# A restore onto a FRESH target with the OLD passphrase is already covered by key-rotation.sh (step C).
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] \
#        scripts/drills/kek-archive.sh   (one EMPTY PostgreSQL database; the restores run in place)
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin kek-archive
I=inst
P="$(drill_port 71)"
d="$DRILL_DIR/$I"
OLD_PW="$KEYORIX_MASTER_PASSWORD"
NEW_PW="drill-rotated-$(rand_hex 16)"
EXT="$DRILL_DIR/external"
mkdir -p "$EXT"

# keyhash: the key files of the instance as one fingerprint (the wrapped DEK and the salt).
keyhash() { shasum -a 256 "$d/keys/dek.key" "$d/keys/kek.salt" | cut -d' ' -f1 | tr -d '\n'; }

# try_restore <passphrase> <archive> <flags...>: runs `admin restore` in place; sets RESTORE_RC and RESTORE_OUT.
try_restore() {
    local pw="$1" arch="$2"; shift 2
    RESTORE_RC=0
    RESTORE_OUT="$(KEYORIX_MASTER_PASSWORD="$pw" inst_admin "$I" restore --input "$arch" --overwrite-existing \
        --replace-existing-data "$@" 2>&1)" || RESTORE_RC=$?
}

# starts_with <passphrase>: succeeds when the server starts with that master passphrase (and stops it again).
starts_with() {
    : >"$d/server.log"
    if (KEYORIX_MASTER_PASSWORD="$1" srv_start "$I" "$P") >/dev/null 2>&1; then
        srv_stop "$I"
        return 0
    fi
    rm -f "$d/server.pid"
    return 1
}

step "provision, seed, archive B0 (taken under the OLD passphrase, before rotate-kek)"
inst_new "$I" "$P"
srv_start "$I" "$P"
seed_data "$I" "$P"
srv_stop "$I"
KEYS_OLD="$(keyhash)"
inst_admin "$I" backup --output ./pre-kek.tar.gz >"$DRILL_DIR/backup0.log" 2>&1 \
    || { cat "$DRILL_DIR/backup0.log" >&2; fail "backup B0 failed"; }
cp "$d/pre-kek.tar.gz" "$EXT/"

step "rotate-kek, write after the archive, archive B1 (under the NEW passphrase)"
out="$(env KEYORIX_NEW_MASTER_PASSWORD="$NEW_PW" bash -c 'cd "$1" && shift && exec "$@"' _ "$d" \
    env KEYORIX_CONFIG_PATH=./keyorix.yaml ${PG_PASS:+KEYORIX_DB_PASSWORD="$PG_PASS"} \
    "$DRILL_SERVER_BIN" admin encryption rotate-kek --confirm --config ./keyorix.yaml 2>&1)" \
    || { echo "$out" >&2; fail "rotate-kek failed"; }
grep -q 'KEK rotation complete' <<<"$out" || { echo "$out" >&2; fail "rotate-kek did not report completion"; }
KEYS_NEW="$(keyhash)"
[ "$KEYS_NEW" != "$KEYS_OLD" ] || fail "rotate-kek left the key files unchanged"
export KEYORIX_MASTER_PASSWORD="$NEW_PW"
srv_start "$I" "$P"
verify_seed "$I" "$P"
(umask 077 && printf 'post-kek-marker-%s' "$(rand_hex 6)" >"$d/val.marker")
cli "$I" "$P" secret create --name post-kek-marker --from-file ./val.marker --project 1 --environment 1 >/dev/null \
    || fail "creating the post-rotation marker secret failed"
srv_stop "$I"
inst_admin "$I" backup --output ./post-kek.tar.gz >"$DRILL_DIR/backup1.log" 2>&1 \
    || { cat "$DRILL_DIR/backup1.log" >&2; fail "backup B1 failed"; }
cp "$d/post-kek.tar.gz" "$EXT/"
verify_audit "$I"
AUDIT_ROTATED="$AUDIT_COUNT"
ok "B0 under the OLD passphrase, rotate-kek, a marker write, B1 under the NEW one"

# unchanged <label>: after a refused restore the host is as it was, except for the one
# admin.restore_refused event the refusal records.
unchanged() {
    [ "$(keyhash)" = "$KEYS_NEW" ] || fail "$1: the key files changed"
    KEYORIX_MASTER_PASSWORD="$NEW_PW" inst_admin "$I" encryption validate >"$DRILL_DIR/validate.log" 2>&1 \
        || { cat "$DRILL_DIR/validate.log" >&2; fail "$1: encryption validate fails under the NEW passphrase afterwards"; }
    KEYORIX_MASTER_PASSWORD="$NEW_PW" verify_audit "$I"
    # A refused restore records itself: exactly one admin.restore_refused event (#5332,
    # INV-ADMIN-restore-refusal-recorded), and nothing else.
    [ "$AUDIT_COUNT" = "$((AUDIT_ROTATED + 1))" ] \
        || fail "$1: a refused restore must add exactly one audit event ($AUDIT_ROTATED -> $AUDIT_COUNT events)"
    AUDIT_ROTATED="$AUDIT_COUNT"
}

# ---- A / B. refusals --------------------------------------------------------------------------
step "A. B0 with the NEW passphrase: refused at the unwrap"
try_restore "$NEW_PW" "$EXT/pre-kek.tar.gz"
[ "$RESTORE_RC" -ne 0 ] || fail "restoring the pre-rotation archive with the NEW passphrase succeeded"
grep -q 'failed to unwrap DEK' <<<"$RESTORE_OUT" || { echo "$RESTORE_OUT" >&2; fail "the refusal did not say the DEK could not be unwrapped"; }
unchanged "A"
ok "refused: $(grep -m1 'failed to unwrap DEK' <<<"$RESTORE_OUT" | cut -c1-150); key files untouched, one admin.restore_refused event recorded"

step "B. B0 with the OLD passphrase, no --allow-rollback: refused as a rollback"
try_restore "$OLD_PW" "$EXT/pre-kek.tar.gz"
[ "$RESTORE_RC" -ne 0 ] || fail "the rollback restore ran without --allow-rollback"
grep -q 'BEHIND' <<<"$RESTORE_OUT" || { echo "$RESTORE_OUT" >&2; fail "the refusal did not say the archive is behind the host"; }
grep -q -- '--allow-rollback' <<<"$RESTORE_OUT" || { echo "$RESTORE_OUT" >&2; fail "the refusal did not name --allow-rollback"; }
unchanged "B"
ok "refused: $(grep -m1 'BEHIND' <<<"$RESTORE_OUT" | cut -c1-150); nothing changed"

# ---- C. B0 restored over the rotated host -----------------------------------------------------------
step "C. B0 with the OLD passphrase and --allow-rollback: restored, and the host is back on the OLD key set"
try_restore "$OLD_PW" "$EXT/pre-kek.tar.gz" --allow-rollback
[ "$RESTORE_RC" -eq 0 ] || { echo "$RESTORE_OUT" >&2; fail "the --allow-rollback restore of B0 failed"; }
grep -q 'verify-audit on the restored database: VALID' <<<"$RESTORE_OUT" || { echo "$RESTORE_OUT" >&2; fail "restore did not report a VALID audit chain"; }
[ "$(keyhash)" = "$KEYS_OLD" ] || fail "the restored key files are not the archive's (the OLD) ones"
if starts_with "$NEW_PW"; then fail "the server started with the NEW passphrase after B0 was restored"; fi
grep -qiE 'passphrase|unwrap' "$d/server.log" || { tail -5 "$d/server.log" >&2; fail "the refusal of the NEW passphrase did not mention the passphrase"; }
export KEYORIX_MASTER_PASSWORD="$OLD_PW"
srv_start "$I" "$P"
DRILL_CREDENTIALS_ENDED=1 verify_seed "$I" "$P" # the restore ended the archive's credentials
out="$(cli "$I" "$P" secret list)" || fail "secret list failed after the restore"
if grep -q 'post-kek-marker' <<<"$out"; then fail "the write made after the archive survived the restore"; fi
out="$(cli "$I" "$P" audit logs --limit 100)" || fail "audit logs failed after the restore"
grep -q 'admin.restore_rollback_override' <<<"$out" || { echo "$out" | head -20 >&2; fail "no admin.restore_rollback_override audit row"; }
srv_stop "$I"
verify_audit "$I"
ok "key files = B0's; OLD passphrase starts, NEW refused; post-archive write gone; override audited; chain VALID"

# ---- D. B1 restored: the other direction -----------------------------------------------------------------
step "D. B1 (after rotate-kek): refused with the OLD passphrase, restored with the NEW one"
try_restore "$OLD_PW" "$EXT/post-kek.tar.gz"
[ "$RESTORE_RC" -ne 0 ] || fail "the post-rotation archive restored with the OLD passphrase"
grep -q 'failed to unwrap DEK' <<<"$RESTORE_OUT" || { echo "$RESTORE_OUT" >&2; fail "the refusal did not say the DEK could not be unwrapped"; }
[ "$(keyhash)" = "$KEYS_OLD" ] || fail "the refused restore changed the key files"
# PostgreSQL measures "how far the host has got" by MAX(audit_events.id), and the id sequence is not rewound by
# the restore in C: the host holds 44 events with ids up to 58, so B1 (46 events) reads as BEHIND and needs
# --allow-rollback again; SQLite counts rows and accepts B1 without it. Refused, never silently accepted.
RB=()
if [ "$DRILL_BACKEND" = "postgres" ]; then
    RB=(--allow-rollback)
    echo "    note: on PostgreSQL B1 is refused as BEHIND after the restore in C (ids, not rows, are compared), so --allow-rollback is passed"
fi
try_restore "$NEW_PW" "$EXT/post-kek.tar.gz" ${RB[@]+"${RB[@]}"}
[ "$RESTORE_RC" -eq 0 ] || { echo "$RESTORE_OUT" >&2; fail "restoring B1 with the NEW passphrase failed"; }
[ "$(keyhash)" = "$KEYS_NEW" ] || fail "the restored key files are not B1's (the NEW) ones"
if starts_with "$OLD_PW"; then fail "the server started with the OLD passphrase after B1 was restored"; fi
export KEYORIX_MASTER_PASSWORD="$NEW_PW"
srv_start "$I" "$P"
DRILL_CREDENTIALS_ENDED=1 verify_seed "$I" "$P" # the restore ended the archive's credentials
out="$(cli "$I" "$P" secret list)" || fail "secret list failed after restoring B1"
grep -q 'post-kek-marker' <<<"$out" || fail "the marker write is missing after restoring B1"
srv_stop "$I"
verify_audit "$I"
ok "B1 needs the NEW passphrase; restored, NEW starts, OLD refused, marker back, chain VALID"

drill_end "KEK ARCHIVE DRILL"
