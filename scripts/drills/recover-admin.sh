#!/usr/bin/env bash
# scripts/drills/recover-admin.sh -- lost-admin drill (PILOT-PG-DRILLS-NOV-1 item 2).
#
# The runbook docs/operator/j5-lost-admin.md, driven the way an operator drives it, on SQLite and
# on PostgreSQL:
#   A. a seeded install, its admin with MFA and two live sessions (one CLI, one API); the admin is
#      then "lost": the server is stopped (recover-admin is refused beside a live server);
#   B. refusals change nothing: a wrong recovery key, a username where the email is wanted;
#   C. `keyorix-server admin recover-admin` with the real recovery key (read from stdin): the
#      one-time password is printed with its expiry, the audit chain is VALID offline and grew;
#   D. after the restart: both OLD sessions are revoked (401), the old password is refused, the
#      one-time password opens a setup session that can do nothing else (403, exit 4);
#   E. setup: `mfa enroll` + `mfa activate`, then `change-password` ends the setup session; the
#      one-time password is dead; a normal login now needs the new password AND a code;
#   F. the audit trail shows `admin.recover_admin` (host user named) and the end of the setup
#      session; nothing else was touched (secrets, share and the machine token still work);
#      `verify-audit` is VALID at the end.
# One-time-password EXPIRY has its own journey (journey21_otp_expiry_test.go); here only the
# `Expires:` line is checked.
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] \
#        [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/drills/recover-admin.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin recover-admin
I=inst
P="$(drill_port 51)"
d="$DRILL_DIR/$I"
ADMIN_EMAIL="admin@drill.local" # seed_data creates the first admin with this email
OLD_ADMIN_PW="$DRILL_ADMIN_PASSWORD"
NEW_ADMIN_PW="Drill-Reset-Passw0rd!-$(rand_hex 6)"

# old_cli <args...>: the CLI with the session saved BEFORE the recovery (home-old), not the live one.
old_cli() {
    (
        cd "$d"
        HOME="$d/home-old" KEYORIX_CA_FILE="$d/certs/server.crt" KEYORIX_SERVER="https://127.0.0.1:$P" \
            "$DRILL_CLI_BIN" "$@"
    )
}

# ---- A. a seeded install with live sessions ---------------------------------------
step "A. provision, seed, take two live admin sessions"
inst_new "$I" "$P"
srv_start "$I" "$P"
seed_data "$I" "$P"
OLD_SECRET="$(cat "$d/mfa.secret")"
login_admin "$I" "$P"
cp -R "$d/home" "$d/home-old"
OLD_API_HDR="$d/bearer.old-session.hdr"
api_login "$I" "$P" admin "$DRILL_ADMIN_PASSWORD" "$OLD_SECRET" "$OLD_API_HDR"
[ "$(http_code "$I" "$P" /api/v1/projects "$OLD_API_HDR")" = "200" ] || fail "the API session does not work before the recovery"
cli "$I" "$P" project list >/dev/null || fail "the CLI session does not work before the recovery"
ok "two admin sessions (CLI + API) work before the recovery"

step "A. recover-admin beside a LIVE server is refused"
out="$(printf '%s' 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH-JJJJJ-KKKKK-LL' \
    | inst_admin "$I" recover-admin --user "$ADMIN_EMAIL" --recovery-key - 2>&1)" \
    && fail "recover-admin ran beside a live server"
grep -qi 'stop it first' <<<"$out" || { echo "$out" >&2; fail "the live-server refusal did not say to stop the server"; }
ok "refused: $(grep -i 'stop it first' <<<"$out" | head -1 | cut -c1-110)"
[ "$(http_code "$I" "$P" /api/v1/projects "$OLD_API_HDR")" = "200" ] || fail "the refused recover-admin disturbed a session"

step "A. the admin is 'lost': stop the server, record the recovery key, note the chain"
srv_stop "$I"
verify_audit "$I"
AUDIT_BEFORE="$AUDIT_COUNT"
out="$(inst_admin "$I" recovery-key rotate 2>&1)" || { echo "$out" >&2; fail "recovery-key rotate failed"; }
RECOVERY_KEY="$(parse_recovery_key "$out")"
[ -n "$RECOVERY_KEY" ] || fail "no recovery key in 'recovery-key rotate' output"
ok "recovery key generated (not printed)"

# ---- B. refusals change nothing ------------------------------------------------------
step "B. a WRONG recovery key is refused, no one-time password is printed"
out="$(printf '%s' 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH-JJJJJ-KKKKK-LL' \
    | inst_admin "$I" recover-admin --user "$ADMIN_EMAIL" --recovery-key - 2>&1)" \
    && fail "recover-admin accepted a wrong recovery key"
grep -q 'One-time password' <<<"$out" && fail "a refused recover-admin printed a one-time password"
ok "refused: $(grep -E 'rror' <<<"$out" | head -1 | cut -c1-110)"

step "B. --user wants the EMAIL: the username is refused"
out="$(printf '%s' "$RECOVERY_KEY" | inst_admin "$I" recover-admin --user admin --recovery-key - 2>&1)" \
    && fail "recover-admin accepted a username where an email is required"
grep -qi 'not found' <<<"$out" || { echo "$out" >&2; fail "the username refusal did not say 'not found'"; }
ok "refused: $(grep -E 'rror' <<<"$out" | head -1 | cut -c1-110)"

# ---- C. the recovery ------------------------------------------------------------------
step "C. recover-admin with the real recovery key (read from stdin)"
out="$(printf '%s' "$RECOVERY_KEY" | inst_admin "$I" recover-admin --user "$ADMIN_EMAIL" --recovery-key - 2>&1)" \
    || { echo "$out" >&2; fail "recover-admin failed with the right recovery key"; }
grep -q '^Recovered admin account: admin' <<<"$out" || { echo "$out" >&2; fail "recover-admin did not report the recovered account"; }
grep -qE '[0-9]+ active session\(s\)' <<<"$out" || { echo "$out" >&2; fail "recover-admin did not report the revoked sessions"; }
grep -q '^Expires: ' <<<"$out" || { echo "$out" >&2; fail "recover-admin printed no one-time password expiry"; }
ONE_TIME_PW="$(parse_one_time_password "$out")"
[ -n "$ONE_TIME_PW" ] || { echo "$out" >&2; fail "no one-time password in recover-admin output"; }
ok "recovered: $(grep -E '^Recovered admin account' <<<"$out"), $(grep -E '^Expires: ' <<<"$out" | cut -c1-40)..."

step "C. the audit chain is VALID offline and grew"
verify_audit "$I"
[ "$AUDIT_COUNT" -gt "$AUDIT_BEFORE" ] || fail "the chain did not grow with the recovery (was $AUDIT_BEFORE, now $AUDIT_COUNT)"
ok "chained events $AUDIT_BEFORE -> $AUDIT_COUNT"

# ---- D. after the restart: old sessions gone, setup session confined -----------------------
step "D. restart: the old sessions are revoked, the old password is refused"
srv_start "$I" "$P"
[ "$(http_code "$I" "$P" /api/v1/projects "$OLD_API_HDR")" = "401" ] || fail "the pre-recovery API session still works"
if old_cli project list >"$DRILL_DIR/old-cli.log" 2>&1; then fail "the pre-recovery CLI session still works"; fi
ok "pre-recovery API session: 401; pre-recovery CLI session: refused"
if DRILL_CLI_PASSWORD="$OLD_ADMIN_PW" KEYORIX_MFA_CODE="$(totp_fresh "$OLD_SECRET")" \
    cli "$I" "$P" login --server "https://127.0.0.1:$P" --username admin >/dev/null 2>&1; then
    fail "the old password still logs in"
fi
ok "the old password is refused"

step "D. the one-time password opens a setup session that can do nothing else"
DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username admin >/dev/null \
    || fail "login with the one-time password failed"
rc=0
out="$(cli "$I" "$P" project list 2>&1)" || rc=$?
[ "$rc" -ne 0 ] || fail "a setup session listed projects"
grep -qiE 'Finish account setup|403' <<<"$out" || { echo "$out" >&2; fail "the setup-session refusal did not say what is owed"; }
ok "setup session confined (exit $rc): $(echo "$out" | head -1 | cut -c1-110)"

# ---- E. setup: second factor, then a real password --------------------------------------------
step "E. re-enrol MFA, then change the password (the last step ends the setup session)"
out="$(cli "$I" "$P" mfa enroll)" || fail "mfa enroll failed in the setup session"
NEW_SECRET="$(grep -E '^  [A-Z2-7]+$' <<<"$out" | tr -d '[:space:]')"
[ -n "$NEW_SECRET" ] || fail "no MFA secret in mfa enroll output"
[ "$NEW_SECRET" != "$OLD_SECRET" ] || fail "re-enrolment handed back the OLD MFA secret"
(umask 077 && printf '%s' "$NEW_SECRET" >"$d/mfa.secret")
out="$(KEYORIX_MFA_CODE="$(totp_fresh "$NEW_SECRET")" DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" mfa activate)" \
    || fail "mfa activate failed in the setup session"
grep -q 'MFA enabled' <<<"$out" || { echo "$out" >&2; fail "mfa activate did not say MFA is enabled"; }
if cli "$I" "$P" project list >/dev/null 2>&1; then fail "the setup session was lifted before the password change"; fi
out="$(KEYORIX_CURRENT_PASSWORD="$ONE_TIME_PW" KEYORIX_NEW_PASSWORD="$NEW_ADMIN_PW" cli "$I" "$P" change-password)" \
    || fail "change-password failed in the setup session"
grep -q 'session has ended' <<<"$out" || { echo "$out" >&2; fail "change-password did not end the setup session"; }
if cli "$I" "$P" project list >/dev/null 2>&1; then fail "the setup session survived the end of setup"; fi
ok "MFA re-enrolled (new secret), password changed, setup session ended"

step "E. the one-time password is dead; a normal login needs the new password AND a code"
if DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username admin >/dev/null 2>&1; then
    fail "the one-time password still logs in"
fi
if DRILL_CLI_PASSWORD="$NEW_ADMIN_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username admin >/dev/null 2>&1; then
    fail "the new password logged in without a second factor"
fi
DRILL_ADMIN_PASSWORD="$NEW_ADMIN_PW" login_admin "$I" "$P"
cli "$I" "$P" project list >/dev/null || fail "full access is not back after the MFA login"
ok "one-time password refused; new password alone refused; new password + code: full access"

# ---- F. audit trail and the rest of the install ---------------------------------------------------
step "F. the audit trail shows the recovery and the end of setup"
logs="$(cli "$I" "$P" audit logs --limit 100)" || fail "audit logs failed"
for want in admin.recover_admin auth.account_setup_completed 'run by host user'; do
    grep -qF "$want" <<<"$logs" || { echo "$logs" | head -40 >&2; fail "audit logs have no '$want'"; }
done
ok "audit: admin.recover_admin (host user named) and auth.account_setup_completed present"

step "F. nothing else was touched: secrets, versions, share and the machine token"
DRILL_ADMIN_PASSWORD="$NEW_ADMIN_PW" verify_seed "$I" "$P"
srv_stop "$I"
verify_audit "$I"

drill_end "RECOVER ADMIN DRILL"
