#!/usr/bin/env bash
# scripts/drills/upgrade.sh -- upgrade drill (PROD-OPS-1 item 1).
#
# Starts the OLD release (DRILL_OLD_SERVER_BIN, e.g. the newest
# tag built with `go build ./server`), seeds realistic data through the current CLI
# (projects, secrets with versions, a share, users, an MFA-enrolled admin, a machine
# identity and token, and the audit history all of that writes), stops it, swaps in
# the binary under test (DRILL_SERVER_BIN, default: this checkout) and checks:
#   - the new binary boots on the old data and says in its startup log what
#     docs/UPGRADING.md says it will say;
#   - every seeded secret still decrypts, versions, share, MFA login and machine
#     token all still work;
#   - `admin verify-audit` is VALID before and after the upgrade;
#   - the audit trail grew (the upgrade did not rewrite history);
#   - the OLD binary is REFUSED on the upgraded database (schema-epoch message, non-zero exit, no
#     healthy answer): this is what makes the backup the only way back. A pair of builds that
#     share an epoch must say so with DRILL_OLD_MAY_START=1 (checked: differing epochs abort the
#     drill); the default is that the
#     refusal is required, so a floor that stopped refusing turns the drill red;
#   - rollback by restore (upgrade-rollback.md 4B): a backup taken with the OLD binary before
#     the upgrade is restored into the OLD binary afterwards; login, a decrypted secret and
#     `admin verify-audit` VALID work again, the restored audit chain starts with the pre-upgrade chain
#     (checked against an anchor exported before the backup) and adds only the restore's own events,
#     and the post-upgrade write is gone.
#
# Usage:
#   DRILL_OLD_SERVER_BIN=/path/old/keyorix-server \
#   [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=/path/dsn.txt] scripts/drills/upgrade.sh
#   DRILL_OLD_RELEASE=latest|vX.Y.Z scripts/drills/upgrade.sh   # download the published server
#       binary of that release (newest final release for "latest") and check it against the
#       release's own checksums.txt before running it
#
# Exit 0 = every check passed; the last line is "UPGRADE DRILL PASSED".
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [ -z "${DRILL_OLD_SERVER_BIN:-}" ] && [ -z "${DRILL_OLD_RELEASE:-}" ]; then
    fail "set DRILL_OLD_SERVER_BIN to the previous release keyorix-server binary, or DRILL_OLD_RELEASE=latest|vX.Y.Z"
fi
[ -z "${DRILL_OLD_SERVER_BIN:-}" ] || [ -x "$DRILL_OLD_SERVER_BIN" ] || fail "DRILL_OLD_SERVER_BIN is not executable"

drill_begin upgrade
NEW_SERVER_BIN="$DRILL_SERVER_BIN"

# fetch_old_release <latest|tag>: the published keyorix-server of a release, verified against the
# release's own checksums.txt (docs/operator/upgrade-rollback.md, "Verifying a release candidate" 2).
# Sets DRILL_OLD_SERVER_BIN. A download or checksum failure is a drill failure, never a skip.
fetch_old_release() {
    local want="$1" tag os arch asset base d sum got
    if [ "$want" = "latest" ]; then
        # /releases/latest answers with a redirect to the newest non-prerelease, non-draft tag
        tag="$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/keyorixhq/keyorix/releases/latest)" \
            || fail "cannot resolve the latest release of keyorixhq/keyorix"
        tag="${tag##*/}"
    else
        tag="$want"
    fi
    case "$tag" in v[0-9]*) ;; *) fail "release tag '$tag' does not look like vX.Y.Z" ;; esac
    case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) fail "no release binary for $(uname -s)" ;; esac
    case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; arm64 | aarch64) arch=arm64 ;; *) fail "no release binary for $(uname -m)" ;; esac
    asset="keyorix-server_${os}_${arch}"
    base="https://github.com/keyorixhq/keyorix/releases/download/$tag"
    d="$DRILL_DIR/old-release"
    mkdir -p "$d"
    step "download the $tag server binary ($asset)"
    curl -fsSL -o "$d/checksums.txt" "$base/checksums.txt" || fail "cannot download $base/checksums.txt"
    curl -fsSL -o "$d/$asset" "$base/$asset" || fail "cannot download $base/$asset"
    sum="$(grep " $asset\$" "$d/checksums.txt" | head -1 | awk '{print $1}' || true)"
    [ -n "$sum" ] || fail "$tag checksums.txt has no line for $asset"
    if command -v sha256sum >/dev/null; then
        got="$(sha256sum "$d/$asset" | awk '{print $1}')"
    else
        got="$(shasum -a 256 "$d/$asset" | awk '{print $1}')"
    fi
    [ "$got" = "$sum" ] || fail "$asset of $tag does not match its checksums.txt (want $sum, got $got)"
    chmod +x "$d/$asset"
    DRILL_OLD_SERVER_BIN="$d/$asset"
    ok "$tag $asset matches checksums.txt ($sum)"
}
if [ -n "${DRILL_OLD_RELEASE:-}" ] && [ -z "${DRILL_OLD_SERVER_BIN:-}" ]; then
    fetch_old_release "$DRILL_OLD_RELEASE"
elif [ -n "${DRILL_OLD_RELEASE:-}" ]; then
    echo "    NOTE: DRILL_OLD_SERVER_BIN and DRILL_OLD_RELEASE are both set; using DRILL_OLD_SERVER_BIN ($DRILL_OLD_SERVER_BIN)"
fi
PORT="$(drill_port 1)"
INST=inst

old_ver="$("$DRILL_OLD_SERVER_BIN" --version 2>&1 | head -1)"
new_ver="$("$NEW_SERVER_BIN" --version 2>&1 | head -1)"
echo "==> old: $old_ver"
echo "==> new: $new_ver"

# ---- 1. old release: provision and seed ------------------------------------
DRILL_SERVER_BIN="$DRILL_OLD_SERVER_BIN"
inst_new "$INST" "$PORT"
srv_start "$INST" "$PORT" "$DRILL_OLD_SERVER_BIN"
seed_data "$INST" "$PORT"
step "verify the seed on the OLD release"
verify_seed "$INST" "$PORT"

# MACHTOKEN-DEFAULT-1 (#6055): a token asked for with no lifetime never expired before the upgrade
# (the seed's own token carries --expires-in-days 30). It must stay valid and never-expiring after.
step "machine token issued with no lifetime on the OLD release"
out="$(cli "$INST" "$PORT" machine token issue drill-ci --name drill-token-nolife --project default)" \
    || fail "machine token issue (no lifetime) on the old release"
grep -qx 'Expires: never' <<<"$out" || fail "the old release did not issue a never-expiring token for no lifetime:
$(grep -v '^Token:' <<<"$out")"
write_bearer "$DRILL_DIR/$INST/bearer.machine-nolife.hdr" "$(awk '/^Token:/ {print $2}' <<<"$out")"
ok "token minted before the upgrade: Expires: never"

# audit checkpoints and the append-only audit writer flush on stop
srv_stop "$INST"
export DRILL_ADMIN_BIN="$DRILL_OLD_SERVER_BIN"  # lib.sh inst_admin runs this binary
step "pre-upgrade audit chain of the OLD binary (server stopped; the backup below is taken from exactly this chain)"
# export-checkpoint and backup each append an audit event (backup writes admin.backup_created AFTER it
# takes its snapshot), so the count that matters is the one taken after the export and BEFORE the backup:
# that is the number of events the archive holds. A count taken after the backup is one event longer.
mkdir -p "$DRILL_DIR/$INST/anchors-pre-backup"
inst_admin "$INST" audit export-checkpoint --output ./anchors-pre-backup/anchor-pre-backup.json \
    >"$DRILL_DIR/export-checkpoint-pre-backup.log" 2>&1 \
    || { tail -5 "$DRILL_DIR/export-checkpoint-pre-backup.log" >&2; fail "admin audit export-checkpoint with the old binary failed"; }
[ -s "$DRILL_DIR/$INST/anchors-pre-backup/anchor-pre-backup.json" ] || fail "pre-backup anchor file is empty"
ok "anchor written: anchors-pre-backup/anchor-pre-backup.json"
# without the key verify-audit leaves an --anchor UNAUTHENTICATED and does not cross-check it
inst_admin "$INST" audit export-checkpoint-key --output ./anchors-pre-backup/checkpoint.key \
    >"$DRILL_DIR/export-checkpoint-key-pre-backup.log" 2>&1 \
    || { tail -5 "$DRILL_DIR/export-checkpoint-key-pre-backup.log" >&2; fail "admin audit export-checkpoint-key with the old binary failed"; }
verify_audit "$INST"
audit_snapshot="$AUDIT_COUNT"
[ -n "$audit_snapshot" ] || fail "verify-audit of the old binary printed no 'chained events:' count"
step "pre-upgrade backup with the OLD binary (server stopped; the rollback leg restores it)"
inst_admin "$INST" backup --output ./pre-upgrade.tar.gz >"$DRILL_DIR/backup-pre-upgrade.log" 2>&1 \
    || { cat "$DRILL_DIR/backup-pre-upgrade.log" >&2; fail "admin backup with the old binary failed"; }
[ -s "$DRILL_DIR/$INST/pre-upgrade.tar.gz" ] || fail "pre-upgrade backup archive is empty"
ok "archive $(wc -c <"$DRILL_DIR/$INST/pre-upgrade.tar.gz" | tr -d ' ') bytes"
verify_audit "$INST"
audit_before="$AUDIT_COUNT"
unset DRILL_ADMIN_BIN

# ---- 2. swap the binary ----------------------------------------------------
step "dry checks with the NEW binary while the server is stopped"
DRILL_SERVER_BIN="$NEW_SERVER_BIN"
out="$(inst_admin "$INST" validate 2>&1)" || { echo "$out" >&2; fail "admin validate failed on the old data with the new binary"; }
ok "admin validate"

step "start the NEW binary on the OLD data"
: >"$DRILL_DIR/$INST/server.log"
srv_start "$INST" "$PORT" "$NEW_SERVER_BIN"
cp "$DRILL_DIR/$INST/server.log" "$DRILL_DIR/startup-after-upgrade.log"

step "startup log matches docs/UPGRADING.md"
log="$DRILL_DIR/startup-after-upgrade.log"
if grep -qiE 'panic|fatal|FAIL' "$log"; then
    grep -iE 'panic|fatal|FAIL' "$log" | head -5 >&2
    fail "startup log of the new binary contains an error line"
fi
# UPGRADING.md: a v0.95.x->v0.96 upgrade logs the ADR-112 grace line. From v0.96.x
# on the config already has require_mfa: true written by admin init, so no grace line.
if grep -q 'ADR-112 grace period' "$log"; then
    echo "    NOTE: ADR-112 grace period line present (expected only when upgrading a pre-v0.96 config)"
fi
ok "no error lines at startup (log: $log)"
# UPGRADING.md 6c: PostgreSQL logs the audit durability level at start; SQLite runs strict only.
if [ "$DRILL_BACKEND" = "postgres" ]; then
    grep -q 'INFO: audit durability: standard' "$log" || fail "UPGRADING.md 6c says a PostgreSQL start logs 'audit durability: standard'; the log has no such line"
    ok "log carries the 6c audit durability line"
fi

step "verify the seed on the NEW release"
verify_seed "$INST" "$PORT"

step "machine token lifetimes after the upgrade (MACHTOKEN-DEFAULT-1, docs/upgrading.d/machine-token-default-lifetime.md)"
out="$(http_body "$INST" "$PORT" "/api/v1/secrets/1?include_value=true" "$DRILL_DIR/$INST/bearer.machine-nolife.hdr")"
grep -qF "$(cat "$DRILL_DIR/$INST/expect.secret1")" <<<"$out" || fail "the never-expiring token minted before the upgrade no longer reads secret 1: $out"
out="$(cli "$INST" "$PORT" machine token list drill-ci --project default)" || fail "machine token list after the upgrade"
row="$(grep -E '^[0-9]+ +drill-token-nolife ' <<<"$out" || true)"
grep -qE ' never( |$)' <<<"$row" \
    || fail "the token minted without a lifetime before the upgrade does not still read 'never' in the list:
$out"
ok "token minted before the upgrade: still valid, still never expires"
out="$(cli "$INST" "$PORT" machine token issue drill-ci --name drill-token-default --project default)" \
    || fail "machine token issue (no lifetime) on the new release"
got="$(awk '/^Expires:/ {print $2}' <<<"$out")"
want_lo="$(date -u -d '+89 days' +%F 2>/dev/null || date -u -v+89d +%F)"
want_hi="$(date -u -d '+91 days' +%F 2>/dev/null || date -u -v+91d +%F)"
{ [[ "$got" > "$want_lo" || "$got" == "$want_lo" ]] && [[ "$got" < "$want_hi" || "$got" == "$want_hi" ]]; } \
    || fail "a token issued with no lifetime on the new release expires '$got', want a date 89-91 days from today ($want_lo .. $want_hi)"
ok "token minted after the upgrade with no lifetime: Expires: $got (90-day default)"
write_bearer "$DRILL_DIR/$INST/bearer.machine-default.hdr" "$(awk '/^Token:/ {print $2}' <<<"$out")"
out="$(http_body "$INST" "$PORT" "/api/v1/secrets/1?include_value=true" "$DRILL_DIR/$INST/bearer.machine-default.hdr")"
grep -qF "$(cat "$DRILL_DIR/$INST/expect.secret1")" <<<"$out" || fail "the 90-day token cannot read secret 1: $out"
ok "90-day token authenticates and reads"
out="$(cli "$INST" "$PORT" machine token issue drill-ci --name drill-token-never --project default --never-expires)" \
    || fail "machine token issue --never-expires on the new release"
grep -qx 'Expires: never' <<<"$out" || fail "--never-expires did not issue a never-expiring token"
ok "--never-expires still available: Expires: never"

step "write after the upgrade"
(umask 077 && printf 'post-upgrade-%s' "$(rand_hex 6)" >"$DRILL_DIR/$INST/val.post")
cli "$INST" "$PORT" secret create --name post-upgrade --from-file ./val.post --project 1 --environment 1 >/dev/null \
    || fail "cannot write a secret after the upgrade"
out="$(cli "$INST" "$PORT" secret get --id 4 --show-value)"
grep -qF "$(cat "$DRILL_DIR/$INST/val.post")" <<<"$out" || fail "post-upgrade secret does not read back"
ok "post-upgrade write + read"
# pilot-install.md step 8: an anchor needs a fresh checkpoint, written with the server running
cli "$INST" "$PORT" audit checkpoint >"$DRILL_DIR/checkpoint-after-upgrade.log" 2>&1 \
    || { tail -5 "$DRILL_DIR/checkpoint-after-upgrade.log" >&2; fail "keyorix audit checkpoint failed on the new binary"; }
ok "audit checkpoint written (pilot-install.md step 8)"

srv_stop "$INST"
step "verify-audit with the NEW binary"
verify_audit "$INST"
[ "${AUDIT_COUNT:-0}" -gt "${audit_before:-0}" ] 2>/dev/null \
    || fail "audit trail did not grow across the upgrade (before ${audit_before:-?}, after ${AUDIT_COUNT:-?})"
ok "audit trail grew: $audit_before -> $AUDIT_COUNT chained events"

# pilot-install.md step 7: the posture check on the upgraded install (server stopped)
step "admin validate --posture with the NEW binary (pilot-install.md step 7)"
posture_rc=0
inst_admin "$INST" validate --posture >"$DRILL_DIR/posture.log" 2>&1 || posture_rc=$?
if [ "$DRILL_BACKEND" = "postgres" ]; then
    # the drill's PostgreSQL is loopback with sslmode=disable (kpg): the one deviation the posture
    # check must name is the unencrypted database connection, and nothing else (pilot-install.md
    # expects "No deviations found." only with sslmode=verify-full).
    if [ "$posture_rc" -ne 1 ] || ! grep -q '^1 deviation(s) found' "$DRILL_DIR/posture.log" \
        || ! grep -q 'insecure_disable_database_tls' "$DRILL_DIR/posture.log"; then
        sed -n '1,12p' "$DRILL_DIR/posture.log" >&2
        fail "posture on a loopback sslmode=disable PostgreSQL is not exactly the database-TLS deviation (exit $posture_rc)"
    fi
    ok "posture: exit 1, exactly one deviation (database TLS off, as configured by the drill)"
else
    if [ "$posture_rc" -ne 0 ] || ! grep -q 'No deviations found' "$DRILL_DIR/posture.log"; then
        sed -n '1,12p' "$DRILL_DIR/posture.log" >&2
        fail "admin validate --posture on the upgraded install is not 'No deviations found.' (exit $posture_rc)"
    fi
    ok "posture: No deviations found."
fi

# pilot-install.md step 8 / ADR-129: the off-host anchor, taken with the server stopped
step "audit anchor (export-checkpoint) after the upgrade"
mkdir -p "$DRILL_DIR/$INST/anchors"
inst_admin "$INST" audit export-checkpoint --output ./anchors/anchor-post-upgrade.json \
    >"$DRILL_DIR/export-checkpoint.log" 2>&1 \
    || { tail -5 "$DRILL_DIR/export-checkpoint.log" >&2; fail "admin audit export-checkpoint failed on the upgraded install"; }
[ -s "$DRILL_DIR/$INST/anchors/anchor-post-upgrade.json" ] || fail "anchor file is empty"
ok "anchor written: anchors/anchor-post-upgrade.json"

# UPGRADING.md 6q: once the database's schema epoch has advanced past what the OLD binary
# supports, the OLD binary must refuse to start on it. The refusal is either the ADR-101
# floor text ("database declares a minimum compatible schema epoch of N ...") or, when no
# floor is recorded, the ADR-097 text ("database schema epoch N is newer than this
# binary's schema epoch M"); both contain "schema epoch", which is what is matched below.
# The refusal is REQUIRED: it is the reason the pre-upgrade backup is the only way back
# (upgrade-rollback.md section 1). A drill that let the old binary start and printed a note
# stayed green on the day the floor stopped refusing. A pair of builds that really share an
# epoch (a patch release) says so with DRILL_OLD_MAY_START=1, honoured only once the old backup
# manifest's epoch equals the epoch the new binary logs (drill_require_same_epoch); then the old
# binary starting is reported, and a refusal without the schema-epoch text still fails.
step "downgrade probe: the OLD binary on the migrated data"
if [ "${DRILL_OLD_MAY_START:-}" = "1" ]; then
    # srv_start appends: without this the new binary's own "schema epoch" startup line (logged on
    # every start) would satisfy the grep below, whatever the old binary died of
    : >"$DRILL_DIR/$INST/server.log"
    # the opt-out is a claim ("same schema epoch"): compare the epochs before honouring it
    old_epoch="$(drill_backup_epoch "$DRILL_DIR/$INST/pre-upgrade.tar.gz")"
    new_epoch="$(drill_log_epoch "$DRILL_DIR/startup-after-upgrade.log")"
    drill_require_same_epoch "$old_epoch" "$new_epoch"
    ok "DRILL_OLD_MAY_START=1: both binaries report schema epoch $new_epoch"
    if (srv_start "$INST" "$PORT" "$DRILL_OLD_SERVER_BIN") >"$DRILL_DIR/downgrade-probe.out" 2>&1; then
        srv_stop "$INST"
        echo "    NOTE: the old binary started on the migrated data (DRILL_OLD_MAY_START=1: same schema epoch)"
    else
        rm -f "$DRILL_DIR/$INST/server.pid"
        grep -q 'schema epoch' "$DRILL_DIR/$INST/server.log" \
            || { tail -5 "$DRILL_DIR/$INST/server.log" >&2; fail "old binary failed on the migrated data without the documented schema-epoch message"; }
        ok "old binary refused the migrated database with the schema-epoch message"
    fi
else
    # srv_refused fails the drill itself when the server becomes healthy or hangs; a process that
    # exits is the refusal
    echo "    (a 'became healthy where a startup refusal was expected' failure below means the old binary was NOT refused; DRILL_OLD_MAY_START=1 only if both builds share a schema epoch)"
    srv_refused "$INST" "$PORT" "$DRILL_OLD_SERVER_BIN"
    grep -q 'schema epoch' "$DRILL_DIR/$INST/server.log" \
        || { tail -5 "$DRILL_DIR/$INST/server.log" >&2; fail "old binary exited on the migrated data without the documented schema-epoch message"; }
    ok "old binary refused the migrated database with the schema-epoch message"
fi

# ---- 3. rollback by restore (docs/operator/upgrade-rollback.md 4B) ----------------
# The data is now migrated and one secret richer than the pre-upgrade backup. Restore that backup
# with the OLD binary: everything written after it must be gone, and login, a decrypted secret and
# verify-audit must work on the old release again. A v0.97.0 binary is refused over a database a
# newer build has started against (ADR-126 DEK rotation protocol), so the documented path for it
# is a fresh data directory / emptied database; an older binary may still restore in place.
export DRILL_ADMIN_BIN="$DRILL_OLD_SERVER_BIN"
RB="$INST"
# a v0.97.0+ binary refuses a target that holds data unless --replace-existing-data is given
# as well (UPGRADING.md); a v0.96.x binary does not know the flag.
restore_flags=(--overwrite-existing --allow-rollback)
restore_help="$(inst_admin "$INST" restore --help 2>&1 || true)"
if grep -q -- '--replace-existing-data' <<<"$restore_help"; then
    restore_flags+=(--replace-existing-data)
fi
step "rollback 4B, in place: the OLD binary restores over the migrated data (${restore_flags[*]})"
if inst_admin "$INST" restore --input ./pre-upgrade.tar.gz "${restore_flags[@]}" \
    >"$DRILL_DIR/restore-inplace.log" 2>&1; then
    grep -q 'VALID' "$DRILL_DIR/restore-inplace.log" \
        || { tail -20 "$DRILL_DIR/restore-inplace.log" >&2; fail "in-place restore output does not show verify-audit VALID"; }
    ok "in-place restore finished; its own verify-audit said VALID"
elif grep -q 'DEK rotation is older' "$DRILL_DIR/restore-inplace.log"; then
    ok "in-place restore refused with the documented ADR-126 text (upgrade-rollback.md 4B)"
    sed -n 's/^Error: \(this binary.s DEK rotation is older[^.]*\).*/    \1/p' "$DRILL_DIR/restore-inplace.log" | cut -c1-200
    step "rollback 4B, documented path: restore into a FRESH data directory (PostgreSQL: emptied database)"
    RB=rb
    mkdir -p "$DRILL_DIR/$RB/home"
    cp "$DRILL_DIR/$INST/keyorix.yaml" "$DRILL_DIR/$RB/keyorix.yaml"
    cp -R "$DRILL_DIR/$INST/certs" "$DRILL_DIR/$RB/certs"
    cp -R "$DRILL_DIR/$INST/secrets" "$DRILL_DIR/$RB/secrets"
    cp "$DRILL_DIR/$INST/pre-upgrade.tar.gz" "$DRILL_DIR/$RB/pre-upgrade.tar.gz"
    # what verify_seed compares against (client-side seed state, not server data)
    cp "$DRILL_DIR/$INST"/expect.secret* "$DRILL_DIR/$INST"/mfa.secret "$DRILL_DIR/$INST"/bearer.machine.hdr "$DRILL_DIR/$RB/"
    if [ "$DRILL_BACKEND" = "postgres" ]; then
        pg_empty_schema "${DRILL_PG_DSN_FILE:?postgres needs DRILL_PG_DSN_FILE}"
        ok "public schema emptied (a new, empty database for the old binary)"
    fi
    # ADR-129 5.3 (PG-WITNESS-RESTORE-1): the archive is behind the anchor taken after the upgrade, so a
    # restore that reads the anchor directory refuses without --allow-rollback. v0.97.0 has no
    # --anchor-dir, so this probe runs with the NEW binary and must change nothing.
    step "restore --anchor-dir with the NEW binary refuses an archive behind the anchor"
    cp -R "$DRILL_DIR/$INST/anchors" "$DRILL_DIR/$RB/anchors"
    if DRILL_ADMIN_BIN="$NEW_SERVER_BIN" inst_admin "$RB" restore --input ./pre-upgrade.tar.gz --anchor-dir ./anchors \
        >"$DRILL_DIR/restore-anchor-probe.log" 2>&1; then
        fail "restore --anchor-dir accepted an archive that is behind the post-upgrade anchor"
    fi
    grep -q 'anchor-post-upgrade.json' "$DRILL_DIR/restore-anchor-probe.log" \
        || { tail -5 "$DRILL_DIR/restore-anchor-probe.log" >&2; fail "anchor refusal does not name the anchor file"; }
    ok "refused, names anchors/anchor-post-upgrade.json"
    inst_admin "$RB" restore --input ./pre-upgrade.tar.gz >"$DRILL_DIR/restore-rollback.log" 2>&1 \
        || { tail -20 "$DRILL_DIR/restore-rollback.log" >&2; fail "admin restore into a fresh target with the old binary failed"; }
    grep -q 'VALID' "$DRILL_DIR/restore-rollback.log" \
        || { tail -20 "$DRILL_DIR/restore-rollback.log" >&2; fail "restore output does not show verify-audit VALID"; }
    ok "fresh-target restore finished; its own verify-audit said VALID"
else
    tail -20 "$DRILL_DIR/restore-inplace.log" >&2
    fail "in-place restore with the old binary failed with a message other than the documented ADR-126 refusal"
fi

# exit 0 and VALID are not proof of WHICH data came back. The restore appends its own events
# (admin.restore_completed, and admin.restore_rollback_override on an in-place --allow-rollback), so the
# restored chain is longer than the archive's. The check is therefore a prefix check: the chain must
# verify against the anchor (count, head hash) exported from the pre-upgrade chain before the backup, and
# must hold the archive's events plus only the restore's own one or two (offline, read-only).
step "the restored audit chain starts with the pre-upgrade chain"
out="$(inst_admin "$RB" verify-audit --anchor "$DRILL_DIR/$INST/anchors-pre-backup/anchor-pre-backup.json" \
    --checkpoint-key-file "$DRILL_DIR/$INST/anchors-pre-backup/checkpoint.key" 2>&1)" \
    || fail "verify-audit of the restored data against the pre-backup anchor failed:
$out"
grep -qE '^Verdict: VALID$' <<<"$out" || fail "verify-audit of the restored data did not report Verdict: VALID:
$out"
# an anchor that could not be authenticated is advisory only: not a prefix proof
if grep -q 'UNAUTHENTICATED' <<<"$out"; then
    fail "verify-audit could not authenticate the pre-backup anchor or checkpoint, so the prefix was not checked:
$out"
fi
AUDIT_COUNT="$(awk '/chained events:/ {print $3}' <<<"$out")"
[ -n "$AUDIT_COUNT" ] || fail "verify-audit of the restored data printed no 'chained events:' count"
extra=$((AUDIT_COUNT - audit_snapshot))
{ [ "$extra" -ge 1 ] && [ "$extra" -le 2 ]; } \
    || fail "restored audit chain has $AUDIT_COUNT events: expected the pre-upgrade chain ($audit_snapshot) plus the restore's own 1-2 events, got $extra"
ok "restored chain = pre-upgrade chain ($audit_snapshot events, anchored) + $extra restore event(s)"

step "start the OLD binary on the restored data and verify the seed"
: >"$DRILL_DIR/$RB/server.log"
srv_start "$RB" "$PORT" "$DRILL_OLD_SERVER_BIN"
verify_seed "$RB" "$PORT"
if cli "$RB" "$PORT" secret get --id 4 --show-value >/dev/null 2>&1; then
    fail "the post-upgrade secret survived the rollback (recovery point is later than the backup?)"
fi
ok "post-upgrade write is absent: the recovery point is the pre-upgrade backup"
srv_stop "$RB"
verify_audit "$RB"
unset DRILL_ADMIN_BIN

drill_end "UPGRADE DRILL"
