#!/usr/bin/env bash
# scripts/drills/recover-admin-sso.sh -- lost-admin drill for an SSO-created administrator
# (PG-MULTIREPLICA-PROOF-DEC-1 item 4; the local-admin walk is recover-admin.sh).
#
# docs/operator/j5-lost-admin.md for an install whose only administrator was created by the identity
# provider: a provider-scoped external id (`sso:<provider>:<subject>`), NO password hash, and admin
# held through an IdP-synced GROUP, not a direct grant (the shape of server/admin/
# recover_admin_sso_only_test.go, which runs on in-memory SQLite only). There is no IdP in this
# drill: the account is written into the database in that shape, behind keyorix's back, exactly like
# the audit-row deletions of accept-loss.sh. What this proves is `admin recover-admin` and the setup
# session on the account shape an SSO install has, on SQLite and on PostgreSQL; the IdP login itself
# (Keycloak) is journey5_sso_login_test.go and needs the e2e VM.
#   A. a seeded install (local admin), then the SSO administrator is added and the local admin is
#      disabled: the SSO account is the only administrator, and it has no password (refused at login);
#   B. recover-admin is refused beside a live server; with the recovery key (stdin, the SSO account's
#      email) it prints a one-time password; the audit chain is VALID offline and grew;
#   C. after the restart the one-time password opens a setup session that can do nothing else;
#      `mfa enroll` + `mfa activate`, then `change-password` ends it; a normal login needs the new
#      password AND a code; the account is still SSO-linked and still an administrator (an admin-only
#      read works, a secret reads); the audit trail names the recovery; `verify-audit` is VALID.
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] \
#        [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/drills/recover-admin-sso.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin recover-admin-sso
if [ "$DRILL_BACKEND" = "postgres" ] && ! command -v psql >/dev/null; then
    step "no psql on PATH: building the tools/pgsql.go stand-in"
    (cd "$DRILL_REPO_ROOT/scripts/drills/tools" && go build -o "$DRILL_DIR/bin/pgsql" pgsql.go) || fail "cannot build pgsql helper"
fi
I=inst
P="$(drill_port 52)"
d="$DRILL_DIR/$I"
SSO_USER="ada"
SSO_EMAIL="ada@corp.example"
SSO_EXTERNAL_ID="sso:corp:corp|123"
NEW_SSO_PW="Drill-Sso-Reset-Passw0rd!-$(rand_hex 6)"

# db_exec <sql> / db_query <sql>: behind keyorix's back, psql when installed, else tools/pgsql.go; SQLite via sqlite3.
db_run() {
    local mode="$1" sql="$2"
    if [ "$DRILL_BACKEND" = "postgres" ]; then
        local url="postgres://$PG_USER@$PG_HOST:$PG_PORT/$PG_DB?sslmode=disable"
        if command -v psql >/dev/null; then
            if [ "$mode" = exec ]; then
                PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -q -c "$sql"
            else
                PGPASSWORD="$PG_PASS" psql "$url" -v ON_ERROR_STOP=1 -At -c "$sql"
            fi
        else
            PGPASSWORD="$PG_PASS" "$DRILL_DIR/bin/pgsql" "$mode" "$url" "$sql"
        fi
    else
        sqlite3 "$d/keyorix.db" "$sql"
    fi
}
db_exec() { db_run exec "$1"; }
db_query() { db_run query "$1"; }

step "A. provision and seed (local admin), then the SSO administrator becomes the only administrator"
inst_new "$I" "$P"
srv_start "$I" "$P"
seed_data "$I" "$P"
srv_stop "$I"
ADMIN_ROLE="$(db_query "SELECT id FROM roles WHERE name = 'admin'")"
[ -n "$ADMIN_ROLE" ] || fail "no built-in admin role in the database"
# The shape of a JIT-provisioned SSO account (internal/core/sso.go): provider-scoped external id, no
# password hash, active; the admin role comes from an IdP-synced group (no direct user_roles row).
db_exec "INSERT INTO users (username, username_folded, email, email_folded, display_name, password_hash, is_active, account_state, mfa_enabled, external_id, created_at, updated_at) VALUES ('$SSO_USER', '$SSO_USER', '$SSO_EMAIL', '$SSO_EMAIL', 'Ada (SSO)', '', true, 'active', false, '$SSO_EXTERNAL_ID', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)" \
    || fail "cannot insert the SSO account"
SSO_ID="$(db_query "SELECT id FROM users WHERE username = '$SSO_USER'")"
db_exec "INSERT INTO groups (name, name_folded, description, created_at, updated_at) VALUES ('idp-admins', 'idp-admins', 'IdP-synced administrators', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)" \
    || fail "cannot insert the IdP group"
GROUP_ID="$(db_query "SELECT id FROM groups WHERE name = 'idp-admins'")"
db_exec "INSERT INTO group_roles (group_id, role_id, project_id, environment_id) VALUES ($GROUP_ID, $ADMIN_ROLE, 0, 0)" || fail "cannot grant the admin role to the group"
db_exec "INSERT INTO user_groups (user_id, group_id, project_id) VALUES ($SSO_ID, $GROUP_ID, 0)" || fail "cannot add the SSO account to the group"
[ "$(db_query "SELECT count(*) FROM user_roles WHERE user_id = $SSO_ID")" = 0 ] || fail "the SSO account holds a direct role: not the SSO shape"
# the install is now IdP-only: the bootstrap admin is disabled
db_exec "UPDATE users SET is_active = false WHERE username = 'admin'" || fail "cannot disable the bootstrap admin"
ok "SSO administrator '$SSO_USER' (user id $SSO_ID, external id $SSO_EXTERNAL_ID, no password, admin through group idp-admins); the bootstrap admin is disabled"
srv_start "$I" "$P"
if DRILL_CLI_PASSWORD="$NEW_SSO_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username "$SSO_USER" >/dev/null 2>&1; then
    fail "the SSO account logged in with a password it never had"
fi
ok "the SSO account has no password to log in with (login refused), the lost-admin state"
srv_stop "$I"
verify_audit "$I"
AUDIT_BEFORE="$AUDIT_COUNT"
out="$(inst_admin "$I" recovery-key rotate 2>&1)" || { echo "$out" >&2; fail "recovery-key rotate failed"; }
RECOVERY_KEY="$(parse_recovery_key "$out")"
[ -n "$RECOVERY_KEY" ] || fail "no recovery key in 'recovery-key rotate' output"
ok "recovery key generated (not printed)"

step "B. recover-admin on the SSO account (the recovery key is read from stdin)"
out="$(printf '%s' "$RECOVERY_KEY" | inst_admin "$I" recover-admin --user "$SSO_EMAIL" --recovery-key - 2>&1)" \
    || { echo "$out" >&2; fail "recover-admin refused the SSO administrator"; }
grep -q "^Recovered admin account: $SSO_USER" <<<"$out" || { echo "$out" >&2; fail "recover-admin did not report the recovered SSO account"; }
grep -q '^Expires: ' <<<"$out" || { echo "$out" >&2; fail "recover-admin printed no one-time password expiry"; }
ONE_TIME_PW="$(parse_one_time_password "$out")"
[ -n "$ONE_TIME_PW" ] || { echo "$out" >&2; fail "no one-time password in recover-admin output"; }
ok "recovered: $(grep -E '^Recovered admin account' <<<"$out"), $(grep -E '^Expires: ' <<<"$out" | cut -c1-40)..."
verify_audit "$I"
[ "$AUDIT_COUNT" -gt "$AUDIT_BEFORE" ] || fail "the chain did not grow with the recovery (was $AUDIT_BEFORE, now $AUDIT_COUNT)"
ok "chained events $AUDIT_BEFORE -> $AUDIT_COUNT"
[ "$(db_query "SELECT external_id FROM users WHERE id = $SSO_ID")" = "$SSO_EXTERNAL_ID" ] || fail "recover-admin changed the account's external id"
ok "the account is still SSO-linked (external id unchanged)"

step "C. restart: the one-time password opens a setup session that can do nothing else"
srv_start "$I" "$P"
DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username "$SSO_USER" >/dev/null \
    || fail "login with the one-time password failed for the SSO account"
rc=0
out="$(cli "$I" "$P" project list 2>&1)" || rc=$?
[ "$rc" -ne 0 ] || fail "a setup session listed projects"
grep -qiE 'Finish account setup|403' <<<"$out" || { echo "$out" >&2; fail "the setup-session refusal did not say what is owed"; }
ok "setup session confined (exit $rc): $(echo "$out" | head -1 | cut -c1-110)"

step "C. mfa enroll + mfa activate, then change-password (the last step ends the setup session)"
out="$(DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" mfa enroll)" || fail "mfa enroll failed in the setup session"
SSO_SECRET="$(grep -E '^  [A-Z2-7]+$' <<<"$out" | tr -d '[:space:]')"
[ -n "$SSO_SECRET" ] || fail "no MFA secret in mfa enroll output"
(umask 077 && printf '%s' "$SSO_SECRET" >"$d/mfa.sso.secret")
out="$(KEYORIX_MFA_CODE="$(totp_fresh "$SSO_SECRET")" DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" mfa activate)" \
    || fail "mfa activate failed in the setup session"
grep -q 'MFA enabled' <<<"$out" || { echo "$out" >&2; fail "mfa activate did not say MFA is enabled"; }
out="$(KEYORIX_CURRENT_PASSWORD="$ONE_TIME_PW" KEYORIX_NEW_PASSWORD="$NEW_SSO_PW" cli "$I" "$P" change-password)" \
    || fail "change-password failed in the setup session"
grep -q 'session has ended' <<<"$out" || { echo "$out" >&2; fail "change-password did not end the setup session"; }
ok "MFA enrolled, password set, setup session ended"

step "C. normal login (new password + code): still an administrator"
if DRILL_CLI_PASSWORD="$ONE_TIME_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username "$SSO_USER" >/dev/null 2>&1; then
    fail "the one-time password still logs in"
fi
if DRILL_CLI_PASSWORD="$NEW_SSO_PW" cli "$I" "$P" login --server "https://127.0.0.1:$P" --username "$SSO_USER" >/dev/null 2>&1; then
    fail "the new password logged in without a second factor"
fi
DRILL_CLI_PASSWORD="$NEW_SSO_PW" KEYORIX_MFA_CODE="$(totp_fresh "$SSO_SECRET")" \
    cli "$I" "$P" login --server "https://127.0.0.1:$P" --username "$SSO_USER" >/dev/null || fail "login with the new password and a code failed"
out="$(DRILL_CLI_PASSWORD="$NEW_SSO_PW" cli "$I" "$P" user list)" || fail "an admin-only read (user list) failed for the recovered SSO account"
grep -qF "$SSO_EMAIL" <<<"$out" || { echo "$out" >&2; fail "user list does not show the SSO account"; }
out="$(DRILL_CLI_PASSWORD="$NEW_SSO_PW" cli "$I" "$P" secret get --id 1 --show-value)" || fail "secret get failed for the recovered SSO account"
grep -qF "$(cat "$d/expect.secret1")" <<<"$out" || fail "secret 1 does not read the seeded value through the recovered SSO account"
[ "$(db_query "SELECT external_id FROM users WHERE id = $SSO_ID")" = "$SSO_EXTERNAL_ID" ] || fail "the external id changed during setup"
ok "one-time password refused; new password alone refused; new password + code: user list and a secret read work; still SSO-linked"

step "C. the audit trail shows the recovery of the SSO account"
logs="$(DRILL_CLI_PASSWORD="$NEW_SSO_PW" cli "$I" "$P" audit logs --limit 100)" || fail "audit logs failed"
for want in admin.recover_admin auth.account_setup_completed 'run by host user'; do
    grep -qF "$want" <<<"$logs" || { echo "$logs" | head -40 >&2; fail "audit logs have no '$want'"; }
done
ok "audit: admin.recover_admin (host user named) and auth.account_setup_completed present"
srv_stop "$I"
verify_audit "$I"

drill_end "RECOVER ADMIN SSO DRILL"
