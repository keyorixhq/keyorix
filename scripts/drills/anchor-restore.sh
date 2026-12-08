#!/usr/bin/env bash
# scripts/drills/anchor-restore.sh -- restore drill against the PostgreSQL audit-anchor directory
# (PG-ANCHOR-DRILL-1; ADR-127 amendment 1 and ADR-129 5.3-5.5).
#
# Source instance on PostgreSQL with `audit.anchor_publication.dir` set to a directory OUTSIDE the
# database and the instance directory: the server publishes every signed checkpoint into it. The
# drill seeds data, lets checkpoints publish, stops the server, takes `admin backup` and keeps a copy
# of the anchor directory as it stood at backup time (the off-host copy an operator has). The source
# then moves on: one more write and a newer published anchor.
#
# Restore into a fresh, EMPTY target database (DRILL_PG_DSN_FILE2), the replacement-host case:
#   (c) `--anchor-dir` equal to the directory restore writes into (the target's key directory) is
#       refused before any lock file appears: the directory listing is identical afterwards;
#   (a) `--anchor-dir` with the live directory, whose newest anchor is NEWER than the archive, is
#       refused with the rollback text naming the anchor file, and nothing is changed (the target
#       directory listing is unchanged and, in (b), the database still counts as empty);
#   (b) `--anchor-dir` with the anchors of the backup time succeeds, prints `anchors read from:`,
#       restore's own verify-audit says VALID, and `admin verify-audit --anchor-dir` is VALID on the
#       restored database; the same check with the live (newer) directory reads BROKEN, so the
#       restored host cannot pass as the host that moved on.
# Neither directory is ever written, renamed or removed: listing and SHA-256 sums are compared.
# SQLite: SKIP (the anchor directory is the PostgreSQL witness; SQLite has the host witness file,
# covered by accept-loss.sh and backup-restore.sh).
#
# Usage:
#   DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt DRILL_PG_DSN_FILE2=b.txt \
#   [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/drills/anchor-restore.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ "$DRILL_BACKEND" = "postgres" ] \
    || drill_skip_all sqlite "the anchor directory is the PostgreSQL witness (SQLite: accept-loss.sh and backup-restore.sh cover the host witness file)"
[ -n "${DRILL_PG_DSN_FILE:-}" ] && [ -n "${DRILL_PG_DSN_FILE2:-}" ] \
    || drill_skip_all postgres "needs DRILL_PG_DSN_FILE and DRILL_PG_DSN_FILE2 (two EMPTY databases)"

drill_begin anchor-restore
SRC=src
DST=dst
PSRC="$(drill_port 21)"
PDST="$(drill_port 22)"
LIVE="$DRILL_DIR/anchors-live"
AT_BACKUP="$DRILL_DIR/anchors-at-backup"
EXT="$DRILL_DIR/external-media"
mkdir -p "$LIVE" "$EXT"

# fresh_target <name> <port> <dsnfile>: config + certs + secrets copied from the source, NO keys and
# NO database -- what an operator has on a replacement host.
fresh_target() {
    local port="$2" dsnfile="$3" d="$DRILL_DIR/$1"
    mkdir -p "$d/home"
    cp "$DRILL_DIR/$SRC/keyorix.yaml" "$d/keyorix.yaml"
    cp -R "$DRILL_DIR/$SRC/certs" "$d/certs"
    cp -R "$DRILL_DIR/$SRC/secrets" "$d/secrets"
    sed -i.bak -E "s/port: \"$PSRC\"/port: \"$port\"/" "$d/keyorix.yaml"
    pg_parse "$dsnfile"
    sed -i.bak -E "s/name: \"$SRC_PG_DB\"/name: \"$PG_DB\"/" "$d/keyorix.yaml"
    rm -f "$d/keyorix.yaml.bak"
}

# dir_state <dir>: listing with sizes plus SHA-256 of every file, recursive (what "unchanged" means).
dir_state() { (cd "$1" && find . -print | LC_ALL=C sort && find . -type f -exec shasum -a 256 {} + | LC_ALL=C sort); }

anchor_count() { find "$1" -maxdepth 1 -name 'anchor-*.json' | wc -l | tr -d ' '; }

# newest_events <dir>: the largest <chained_events> in the file names anchor-<chained_events>-<head_id>-<sig>.json
newest_events() {
    local f max=0 n
    for f in "$1"/anchor-*.json; do
        [ -e "$f" ] || continue
        n="$(basename "$f" | cut -d- -f2)"
        [ "$n" -gt "$max" ] && max="$n"
    done
    echo "$max"
}

# ---- source -----------------------------------------------------------------
inst_new "$SRC" "$PSRC"
SRC_PG_DB="$PG_DB"
printf '\naudit_checkpoints:\n  schedule: "3s"\n' >>"$DRILL_DIR/$SRC/keyorix.yaml"
# the generated config already has an `audit:` block: put the new key under it, not in a second one
awk -v dir="$LIVE" '{ print } /^audit:[[:space:]]*$/ && !done { print "  anchor_publication:"; print "    dir: \"" dir "\""; done = 1 }' \
    "$DRILL_DIR/$SRC/keyorix.yaml" >"$DRILL_DIR/$SRC/keyorix.yaml.new" || fail "cannot write audit.anchor_publication.dir into the config"
mv "$DRILL_DIR/$SRC/keyorix.yaml.new" "$DRILL_DIR/$SRC/keyorix.yaml"
grep -q "^    dir: \"$LIVE\"" "$DRILL_DIR/$SRC/keyorix.yaml" || fail "the config has no audit.anchor_publication.dir"
srv_start "$SRC" "$PSRC"
seed_data "$SRC" "$PSRC"
step "wait out audit-checkpoint intervals: the server publishes into the anchor directory"
sleep 8
srv_stop "$SRC"
[ "$(anchor_count "$LIVE")" -ge 1 ] || { tail -20 "$DRILL_DIR/$SRC/server.log" >&2; fail "no anchor was published into $LIVE (audit.anchor_publication.dir)"; }
ok "$(anchor_count "$LIVE") anchor file(s) published, newest certifies $(newest_events "$LIVE") events"

step "admin backup (server stopped); keep the anchor directory as it stands at backup time"
inst_admin "$SRC" backup --output ./backup.tar.gz >"$DRILL_DIR/backup.log" 2>&1 \
    || { cat "$DRILL_DIR/backup.log" >&2; fail "admin backup failed"; }
cp "$DRILL_DIR/$SRC/backup.tar.gz" "$EXT/backup.tar.gz"
# an anchor is evidence only when authenticated: the verification key travels off-host with the backup
inst_admin "$SRC" audit export-checkpoint-key --output ./checkpoint.key >/dev/null || fail "audit export-checkpoint-key failed"
cp "$DRILL_DIR/$SRC/checkpoint.key" "$EXT/checkpoint.key"
cp -R "$LIVE" "$AT_BACKUP"
AT_BACKUP_EVENTS="$(newest_events "$AT_BACKUP")"
ok "archive $(wc -c <"$EXT/backup.tar.gz" | tr -d ' ') bytes; anchors at backup time certify $AT_BACKUP_EVENTS events"

step "the source moves on AFTER the backup: one more write and a newer published anchor"
srv_start "$SRC" "$PSRC"
login_admin "$SRC" "$PSRC"
(umask 077 && printf 'after-backup-%s' "$(rand_hex 6)" >"$DRILL_DIR/$SRC/val.after")
cli "$SRC" "$PSRC" secret create --name after-backup --from-file ./val.after --project 1 --environment 1 >/dev/null \
    || fail "post-backup secret create failed"
sleep 8
srv_stop "$SRC"
LIVE_EVENTS="$(newest_events "$LIVE")"
[ "$LIVE_EVENTS" -gt "$AT_BACKUP_EVENTS" ] \
    || fail "the live anchor directory certifies $LIVE_EVENTS events, not more than the $AT_BACKUP_EVENTS at backup time: no newer anchor was published"
ok "live anchors certify $LIVE_EVENTS events, $((LIVE_EVENTS - AT_BACKUP_EVENTS)) beyond the archive"
LIVE0="$(dir_state "$LIVE")"
AT0="$(dir_state "$AT_BACKUP")"

# ---- restore into a fresh, empty target database -------------------------------------
fresh_target "$DST" "$PDST" "$DRILL_PG_DSN_FILE2"
D="$DRILL_DIR/$DST"

step "(c) --anchor-dir equal to the directory restore writes into is refused before any lock file appears (#5252)"
# the target's key directory (dek_path keys/dek.key) is the directory restore writes the key set and
# its lock/journal into: an operator who keeps the anchors "with the data" points --anchor-dir at it
mkdir -p "$D/keys"
T0="$(dir_state "$D")"
if inst_admin "$DST" restore --input "$EXT/backup.tar.gz" --anchor-dir "$D/keys" >"$DRILL_DIR/neg-same-dir.log" 2>&1; then
    fail "restore accepted an --anchor-dir that is a directory it writes into"
fi
grep -q 'is a directory this restore writes into' "$DRILL_DIR/neg-same-dir.log" \
    || { cat "$DRILL_DIR/neg-same-dir.log" >&2; fail "same-directory refusal did not explain itself"; }
[ "$(dir_state "$D")" = "$T0" ] || fail "the refused restore changed the target directory (a lock file or a key appeared)"
ok "refused naming the directory; the target directory is byte-for-byte what it was"

step "(a) restore with the LIVE anchor directory (newer than the archive) is refused as a rollback, nothing changes"
if inst_admin "$DST" restore --input "$EXT/backup.tar.gz" --anchor-dir "$LIVE" >"$DRILL_DIR/neg-rollback.log" 2>&1; then
    fail "restore of an archive behind the newest anchor succeeded without --allow-rollback"
fi
grep -q 'refusing to restore' "$DRILL_DIR/neg-rollback.log" \
    || { cat "$DRILL_DIR/neg-rollback.log" >&2; fail "rollback refusal text missing"; }
grep -q 'BEHIND' "$DRILL_DIR/neg-rollback.log" \
    || { cat "$DRILL_DIR/neg-rollback.log" >&2; fail "rollback refusal does not say BEHIND"; }
grep -q 'the anchor file ' "$DRILL_DIR/neg-rollback.log" \
    || { cat "$DRILL_DIR/neg-rollback.log" >&2; fail "rollback refusal does not name the anchor file that set the reference"; }
[ "$(dir_state "$D")" = "$T0" ] || fail "the refused restore changed the target directory"
[ "$(dir_state "$LIVE")" = "$LIVE0" ] || fail "the refused restore changed the live anchor directory"
ok "refused: $(grep -m1 -o 'is [0-9]* event(s) BEHIND' "$DRILL_DIR/neg-rollback.log"), reference named, target and anchors unchanged"

step "(b) restore with the anchors of the backup time succeeds"
inst_admin "$DST" restore --input "$EXT/backup.tar.gz" --anchor-dir "$AT_BACKUP" >"$DRILL_DIR/restore.log" 2>&1 \
    || { cat "$DRILL_DIR/restore.log" >&2; fail "admin restore with matching anchors failed (the target was not left empty by the refusals?)"; }
grep -q 'anchors read from:' "$DRILL_DIR/restore.log" || { cat "$DRILL_DIR/restore.log" >&2; fail "restore did not print 'anchors read from:'"; }
grep -q 'VALID' "$DRILL_DIR/restore.log" || { cat "$DRILL_DIR/restore.log" >&2; fail "restore output does not show verify-audit VALID"; }
[ "$(dir_state "$AT_BACKUP")" = "$AT0" ] || fail "restore changed the anchor directory it read"
ok "restored; its own verify-audit said VALID; the anchor directory is unchanged"

step "verify-audit on the restored database against the anchor directories"
cp "$EXT/checkpoint.key" "$D/checkpoint.key"
verify_audit "$DST" --anchor-dir "$AT_BACKUP" --checkpoint-key-file ./checkpoint.key
if inst_admin "$DST" verify-audit --anchor-dir "$LIVE" --checkpoint-key-file ./checkpoint.key >"$DRILL_DIR/verify-live.log" 2>&1; then
    cat "$DRILL_DIR/verify-live.log" >&2
    fail "verify-audit passed the restored database against anchors that certify $((LIVE_EVENTS - AT_BACKUP_EVENTS)) events beyond it"
fi
grep -q 'BROKEN' "$DRILL_DIR/verify-live.log" || { cat "$DRILL_DIR/verify-live.log" >&2; fail "verify-audit against the newer anchors did not read BROKEN"; }
[ "$(dir_state "$LIVE")" = "$LIVE0" ] || fail "verify-audit changed the live anchor directory"
ok "restored database: VALID against the backup-time anchors, BROKEN against the newer live ones (it is the older state)"

drill_end "ANCHOR-RESTORE DRILL"
