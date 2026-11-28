#!/usr/bin/env bash
# scripts/drills/break-glass.sh -- break-glass drill (PILOT-PG-DRILLS-NOV-1 item 3).
#
# docs/operator/break-glass-runbook.md section 1 (normal activation), on SQLite and PostgreSQL
# (the 2026-11 walk was SQLite only). There is NO pre-approval step in the product: the grant is
# self-service and immediate (ADR-112 section 3), and the second person's part is the independent
# REVIEW after the grant has ended (TestBreakGlassActivation_HasNoApproverField guards that
# premise). So the drill walks request -> grant -> end -> second-admin review:
#   A. a project member with a role that cannot read secrets, a second project admin, both with
#      MFA (require_mfa is on); the member cannot read the secret and, before enrolling a second
#      factor, cannot activate;
#   B. activation 1 (--ttl 30s): the same member now reads the secret (effect, not exit code),
#      `break-glass list` shows it active; a review of an ACTIVE grant is refused (400);
#   C. expiry: with no admin action the read is denied again after the TTL, the list says
#      `expired`; the activator cannot review their own grant (403); the second admin's review is
#      accepted (200) and a second review of it is refused;
#   D. activation 2 (--ttl 48h, capped by break_glass.max_ttl 1h): the printed expiry is about an
#      hour away, not two days; an admin revokes it early and the read is denied at once;
#   E. the audit trail holds break_glass.activated (x2, justification in it), role.assigned,
#      break_glass.revoked, role.removed and break_glass.reviewed; the compliance report counts
#      0 active of 2; offline, `verify-audit` is VALID and the chain grew.
# Expiry by the scheduled sweeper (jit_access_expiry, opt-in) is not exercised: an expired grant
# stops authorising at once because the authorisation queries filter on its expiry, which is
# what step C checks. The degraded mode (audit log refusing writes) needs a failing audit table
# and is not staged here.
#
# Usage: [DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt] \
#        [DRILL_SERVER_BIN=... DRILL_CLI_BIN=...] scripts/drills/break-glass.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

drill_begin break-glass
I=inst
P="$(drill_port 61)"
d="$DRILL_DIR/$I"
PROJECT_ID=1 # the install's "default" project; seed_data puts secret 1 in it
ONCALL=oncall
ONCALL_PW="Drill-Pager-Passw0rd!-$(rand_hex 6)" # the policy refuses a password containing the username
ADMIN2=admin2
ADMIN2_PW="Drill-Second-Passw0rd!-$(rand_hex 6)"
JUSTIFICATION="INC-4711: prod DB down, paging on-call"

# ucli <user> <password> <args...>: the CLI as another user (own HOME, so own session).
ucli() {
    local who="$1" pw="$2"; shift 2
    mkdir -p "$d/home-$who"
    (
        cd "$d"
        HOME="$d/home-$who" KEYORIX_CA_FILE="$d/certs/server.crt" KEYORIX_SERVER="https://127.0.0.1:$P" \
            KEYORIX_PASSWORD="$pw" "$DRILL_CLI_BIN" "$@"
    )
}

# user_login <user> <password>: password + a fresh TOTP code.
user_login() {
    KEYORIX_MFA_CODE="$(totp_fresh "$(cat "$d/mfa.$1")")" ucli "$1" "$2" login --server "https://127.0.0.1:$P" --username "$1" >/dev/null \
        || fail "login of $1 failed"
}

# enrol_totp <user> <password>: the user is logged in without a second factor; enrol and activate TOTP.
enrol_totp() {
    local who="$1" pw="$2" out secret
    out="$(ucli "$who" "$pw" mfa enroll)" || fail "mfa enroll failed for $who"
    secret="$(grep -E '^  [A-Z2-7]+$' <<<"$out" | tr -d '[:space:]')"
    [ -n "$secret" ] || fail "no MFA secret in mfa enroll output for $who"
    (umask 077 && printf '%s' "$secret" >"$d/mfa.$who")
    KEYORIX_MFA_CODE="$(totp_fresh "$secret")" ucli "$who" "$pw" mfa activate >/dev/null || fail "mfa activate failed for $who"
}

# api_do <method> <path> <hdr-file> [body-file]: HTTP status on stdout, body in $DRILL_DIR/last.body.
api_do() {
    local method="$1" path="$2" hdr="$3" body="${4:-}"
    if [ -n "$body" ]; then
        curl -s -o "$DRILL_DIR/last.body" -w '%{http_code}' --cacert "$d/certs/server.crt" -X "$method" \
            -H @"$hdr" -H 'Content-Type: application/json' -d @"$body" "https://127.0.0.1:$P$path"
    else
        curl -s -o "$DRILL_DIR/last.body" -w '%{http_code}' --cacert "$d/certs/server.crt" -X "$method" \
            -H @"$hdr" "https://127.0.0.1:$P$path"
    fi
}

# can_read <user> <password>: succeeds when the user reads secret 1's value (the effect of the grant).
can_read() {
    local out
    out="$(ucli "$1" "$2" secret get --id 1 --show-value 2>&1)" || return 1
    grep -qF "$(cat "$d/expect.secret1")" <<<"$out"
}

# wait_read_denied <user> <password> <seconds>: the user's read of secret 1 is refused within <seconds>.
wait_read_denied() {
    local _
    for _ in $(seq 1 "$3"); do
        can_read "$1" "$2" || return 0
        sleep 1
    done
    return 1
}

# until_ts <activate-output>: the RFC 3339 expiry the CLI printed ("... until <ts>.").
until_ts() { sed -n 's/.* until \([0-9T:.Z-]*\)\.$/\1/p' <<<"$1" | head -1; }

# ---- A. install, people, the premise ---------------------------------------------------
step "A. provision with break_glass enabled (emergency role project_developer, max_ttl 1h), seed"
inst_new "$I" "$P"
printf '\nbreak_glass:\n  enabled: true\n  emergency_role: project_developer\n  default_ttl: 30m\n  max_ttl: 1h\n' >>"$d/keyorix.yaml"
srv_start "$I" "$P"
seed_data "$I" "$P"
ADMIN_SECRET="$(cat "$d/mfa.secret")"

step "A. a member whose role cannot read secrets, and a second project admin"
ROLE_BODY="$DRILL_DIR/role.body"
printf '{"name":"bg-no-secret-access","description":"member with no secret access (break-glass drill)","permissions":["users.read"]}' >"$ROLE_BODY"
api_login "$I" "$P" admin "$DRILL_ADMIN_PASSWORD" "$ADMIN_SECRET" "$DRILL_DIR/admin.hdr"
[ "$(api_do POST /api/v1/roles "$DRILL_DIR/admin.hdr" "$ROLE_BODY")" = "201" ] || fail "creating the no-secret-access role failed: $(cat "$DRILL_DIR/last.body")"
KEYORIX_INITIAL_PASSWORD="$ONCALL_PW" cli "$I" "$P" user create --username "$ONCALL" --email "$ONCALL@drill.local" >/dev/null || fail "user create $ONCALL"
cli "$I" "$P" rbac assign-role --user "$ONCALL@drill.local" --role bg-no-secret-access --project default >/dev/null || fail "assign role to $ONCALL"
KEYORIX_INITIAL_PASSWORD="$ADMIN2_PW" cli "$I" "$P" user create --username "$ADMIN2" --email "$ADMIN2@drill.local" >/dev/null || fail "user create $ADMIN2"
cli "$I" "$P" rbac assign-role --user "$ADMIN2@drill.local" --role project_admin --project default >/dev/null || fail "assign role to $ADMIN2"
ok "$ONCALL (users.read only) and $ADMIN2 (project_admin) are members of the default project"

step "A. require_mfa: the member cannot activate before enrolling a second factor"
ucli "$ONCALL" "$ONCALL_PW" login --server "https://127.0.0.1:$P" --username "$ONCALL" >/dev/null || fail "first login of $ONCALL failed"
if out="$(ucli "$ONCALL" "$ONCALL_PW" break-glass activate --project-id "$PROJECT_ID" --justification "$JUSTIFICATION" 2>&1)"; then
    fail "break-glass activation worked without a second factor: $out"
fi
grep -qi 'multi-factor' <<<"$out" || { echo "$out" >&2; fail "the refusal did not name multi-factor authentication"; }
ok "refused: $(echo "$out" | head -1 | cut -c1-120)"
enrol_totp "$ONCALL" "$ONCALL_PW"
user_login "$ONCALL" "$ONCALL_PW"
ucli "$ONCALL" "$ONCALL_PW" login --server "https://127.0.0.1:$P" --username "$ONCALL" >/dev/null 2>&1 \
    && fail "$ONCALL logged in with the password alone after enrolling MFA"
ucli "$ADMIN2" "$ADMIN2_PW" login --server "https://127.0.0.1:$P" --username "$ADMIN2" >/dev/null || fail "first login of $ADMIN2 failed"
enrol_totp "$ADMIN2" "$ADMIN2_PW"
api_login "$I" "$P" "$ADMIN2" "$ADMIN2_PW" "$(cat "$d/mfa.$ADMIN2")" "$DRILL_DIR/admin2.hdr"
api_login "$I" "$P" "$ONCALL" "$ONCALL_PW" "$(cat "$d/mfa.$ONCALL")" "$DRILL_DIR/oncall.hdr"
ok "both have a second factor; API sessions taken for the review calls"

step "A. before the activation the member cannot read secret 1"
user_login "$ONCALL" "$ONCALL_PW"
can_read "$ONCALL" "$ONCALL_PW" && fail "the member could read secret 1 before break-glass"
ok "secret 1 is refused to $ONCALL"

# ---- B. activation 1: request, grant, a review of an active grant ----------------------
step "B. activate with a 30 s lifetime: the same read now works"
out="$(ucli "$ONCALL" "$ONCALL_PW" break-glass activate --project-id "$PROJECT_ID" --justification "$JUSTIFICATION" --ttl 30s 2>&1)" \
    || { echo "$out" >&2; fail "break-glass activate failed"; }
grep -q 'Emergency access activated (id=' <<<"$out" || { echo "$out" >&2; fail "activate did not report an activation"; }
ACT1="$(sed -n 's/.*(id=\([0-9]*\)).*/\1/p' <<<"$out" | head -1)"
[ -n "$ACT1" ] || fail "no activation id in: $out"
T0=$SECONDS
can_read "$ONCALL" "$ONCALL_PW" || fail "the member cannot read secret 1 after activating (activation $ACT1)"
ok "activation $ACT1 granted project_developer: secret 1 now reads ($(echo "$out" | head -1 | cut -c1-100))"

step "B. the admin sees it active; a review of an ACTIVE grant is refused"
list="$(cli "$I" "$P" break-glass list --project-id "$PROJECT_ID")" || fail "break-glass list failed"
grep -qE "^${ACT1}[[:space:]].*active" <<<"$list" || { echo "$list" >&2; fail "the list does not show activation $ACT1 as active"; }
printf '{"note":"checked the on-call work against INC-4711"}' >"$DRILL_DIR/review.body"
code="$(api_do POST "/api/v1/projects/$PROJECT_ID/break-glass/$ACT1/review" "$DRILL_DIR/admin2.hdr" "$DRILL_DIR/review.body")"
[ "$code" = "400" ] || fail "reviewing an active grant: want 400, got $code: $(cat "$DRILL_DIR/last.body")"
ok "list: active; review while active: 400"

# ---- C. expiry and the review by a second admin -------------------------------------------
step "C. no admin action: the grant ends by itself after its 30 s"
wait_read_denied "$ONCALL" "$ONCALL_PW" 60 || fail "the member still reads secret 1 well after the 30 s lifetime"
ok "read denied again $((SECONDS - T0)) s after the activation, nobody revoked anything"
list="$(cli "$I" "$P" break-glass list --project-id "$PROJECT_ID")" || fail "break-glass list failed"
grep -qE "^${ACT1}[[:space:]].*expired" <<<"$list" || { echo "$list" >&2; fail "the list does not show activation $ACT1 as expired"; }
ok "list: expired"

step "C. the activator cannot review their own grant; the second admin can, once"
code="$(api_do POST "/api/v1/projects/$PROJECT_ID/break-glass/$ACT1/review" "$DRILL_DIR/oncall.hdr" "$DRILL_DIR/review.body")"
[ "$code" = "403" ] || fail "the activator's own review: want 403, got $code: $(cat "$DRILL_DIR/last.body")"
code="$(api_do POST "/api/v1/projects/$PROJECT_ID/break-glass/$ACT1/review" "$DRILL_DIR/admin2.hdr" "$DRILL_DIR/review.body")"
[ "$code" = "200" ] || fail "the second admin's review: want 200, got $code: $(cat "$DRILL_DIR/last.body")"
code="$(api_do POST "/api/v1/projects/$PROJECT_ID/break-glass/$ACT1/review" "$DRILL_DIR/admin2.hdr" "$DRILL_DIR/review.body")"
[ "$code" != "200" ] || fail "a second review of the same activation was accepted"
ok "own review: 403; second admin: 200; a repeat: $code"

# ---- D. activation 2: the lifetime ceiling, early revocation ----------------------------------
step "D. a 48 h request is capped at max_ttl (1 h)"
out="$(ucli "$ONCALL" "$ONCALL_PW" break-glass activate --project-id "$PROJECT_ID" \
    --justification "INC-4712: follow-up, rotating the leaked credential" --ttl 48h 2>&1)" \
    || { echo "$out" >&2; fail "the second break-glass activate failed"; }
ACT2="$(sed -n 's/.*(id=\([0-9]*\)).*/\1/p' <<<"$out" | head -1)"
[ -n "$ACT2" ] && [ "$ACT2" != "$ACT1" ] || fail "no new activation id in: $out"
ts="$(until_ts "$out")"
[ -n "$ts" ] || { echo "$out" >&2; fail "no expiry time in the activate output"; }
left="$(jq -rn --arg t "$ts" --argjson now "$(date +%s)" '($t | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) - $now')"
{ [ "$left" -gt 3000 ] && [ "$left" -le 3660 ]; } || fail "a 48h request was granted for ${left}s (max_ttl is 1h = 3600s)"
can_read "$ONCALL" "$ONCALL_PW" || fail "the member cannot read after the second activation"
ok "activation $ACT2 expires in ${left}s, not 48 h"

step "D. an admin revokes it early: the read is denied at once"
cli "$I" "$P" break-glass revoke --project-id "$PROJECT_ID" --activation-id "$ACT2" >/dev/null || fail "break-glass revoke failed"
can_read "$ONCALL" "$ONCALL_PW" && fail "the member still reads secret 1 after the revocation"
list="$(cli "$I" "$P" break-glass list --project-id "$PROJECT_ID")" || fail "break-glass list failed"
grep -qE "^${ACT2}[[:space:]].*revoked" <<<"$list" || { echo "$list" >&2; fail "the list does not show activation $ACT2 as revoked"; }
ok "read denied, list: revoked"

# ---- E. audit, compliance, chain ---------------------------------------------------------------
step "E. the audit trail and the compliance report"
logs="$(cli "$I" "$P" audit logs --limit 100)" || fail "audit logs failed"
for want in break_glass.activated role.assigned break_glass.revoked role.removed break_glass.reviewed "$JUSTIFICATION"; do
    grep -qF "$want" <<<"$logs" || { echo "$logs" | head -40 >&2; fail "audit logs have no '$want'"; }
done
[ "$(grep -c 'break_glass.activated' <<<"$logs")" -eq 2 ] || fail "want exactly 2 break_glass.activated rows"
[ "$(grep -c 'break_glass.reviewed' <<<"$logs")" -eq 1 ] || fail "want exactly 1 break_glass.reviewed row (one review was accepted)"
ok "audit: 2 x break_glass.activated (justification in it), role.assigned, break_glass.revoked, role.removed, 1 x break_glass.reviewed"
rep="$(cli "$I" "$P" compliance report)" || fail "compliance report failed"
grep -qE 'active / total activations[[:space:]]*:[[:space:]]*0 / 2' <<<"$rep" || { echo "$rep" | grep -i -A3 'break-glass' >&2 || true; fail "the compliance report does not say 0 active / 2 total activations"; }
ok "compliance report: active / total activations : 0 / 2"

step "E. offline: the chain is VALID"
srv_stop "$I"
verify_audit "$I"

drill_end "BREAK GLASS DRILL"
