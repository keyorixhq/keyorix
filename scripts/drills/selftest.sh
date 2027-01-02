#!/usr/bin/env bash
# scripts/drills/selftest.sh -- self-test of the drill helpers (DRILL-HYGIENE-1).
#
# No server, no binaries: it sources lib.sh and stubs the commands the helpers call.
#   1. verify_audit on a LARGE output whose first line is the verdict. `echo "$out" | grep -q`
#      under `set -o pipefail` exits 141 (grep -q quits at the first match, echo gets SIGPIPE) and
#      reported a valid audit as a failure at random. The output is far above the pipe buffer, so
#      the old shape fails every time, not at random.
#   2. totp_fresh keeps the last code PER ACCOUNT: with one shared "last code", the sequence
#      A, B, A handed A's already-consumed code back (replay rejected by the server).
#   3. Guard: no `<anything> | grep -q` in scripts/drills/*.sh (the shape behind 1: the left side gets
#      SIGPIPE once grep -q exits, whatever the command is, and a failing left side is also hidden).
#
# Usage: scripts/drills/selftest.sh   (exit 0 = all cases green; run by `go test ./internal/statemap`
# through TestDrillScripts_SelfTestAndNoEchoGrepQ)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <exit-status-of-the-case> (0 = pass)
    if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}

# --- 1. verify_audit with a large output, match on the first line ---------------------------
inst_admin() {
    echo "Verdict: VALID"
    echo "chained events: 7"
    head -c 600000 /dev/zero | tr '\0' 'x'
    echo
}
rc=0
(verify_audit selftest) >"$WORK/va.out" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then cut -c1-80 "$WORK/va.out" | head -5; fi
check "verify_audit accepts VALID on a 600 KB output (exit $rc)" "$rc"

# --- 2. totp_fresh keeps one last code per account -------------------------------------------
DRILL_DIR="$WORK/drill"
mkdir -p "$DRILL_DIR"
totp() { cat "$WORK/code.$1"; }
printf 111111 >"$WORK/code.AAAA"
printf 222222 >"$WORK/code.BBBB"
a1="$(totp_fresh AAAA)"
b1="$(totp_fresh BBBB)"
# Replace the file atomically: a plain `printf >file` truncates first, and the 1 s poll in
# totp_fresh landing in that window read "" and accepted it as a fresh code (flaked in the queue).
(sleep 2; printf 333333 >"$WORK/code.AAAA.new"; mv "$WORK/code.AAAA.new" "$WORK/code.AAAA") &
a2="$(totp_fresh AAAA)"
wait
rc=0
{ [ "$a1" = 111111 ] && [ "$b1" = 222222 ] && [ "$a2" = 333333 ]; } || rc=1
check "totp_fresh A,B,A never replays A's code (got $a1 $b1 $a2)" "$rc"

# --- 4. skip and failure contract (DRILLS-PG-1) -----------------------------------------------
# A skipped leg prints "SKIP <backend>: <reason>" and the drill goes on; a Postgres drill given no
# database skips as a whole with exit 0; a failure exits non-zero; an unknown backend fails.
rc=0
out="$(drill_skip postgres "no witness file")" || rc=1
[ "$out" = "SKIP postgres: no witness file" ] || rc=1
check "drill_skip prints 'SKIP postgres: <reason>' (got: $out)" "$rc"

rc=0
out="$( (DRILL_BACKEND=postgres DRILL_PG_DSN_FILE="" drill_begin selftest-skip) 2>&1)" || rc=$?
case "$out" in SKIP\ postgres:\ *) ;; *) rc=1 ;; esac
check "postgres without DRILL_PG_DSN_FILE: 'SKIP postgres: ...' and exit 0 (exit $rc)" "$rc"

rc=0
(DRILL_BACKEND=mysql drill_begin selftest-badbackend) >/dev/null 2>&1 || rc=$?
ok_rc=0; [ "$rc" -ne 0 ] || ok_rc=1
check "an unknown DRILL_BACKEND exits non-zero (exit $rc)" "$ok_rc"

rc=0
(fail "selftest failure") >/dev/null 2>&1 || rc=$?
ok_rc=0; [ "$rc" -ne 0 ] || ok_rc=1
check "fail exits non-zero (exit $rc)" "$ok_rc"

# --- 5. drill_end prints the elapsed time, then the verdict as the LAST line (RC-DRILLS-NOV-1) -----
# The PR/report summary of a drill is "elapsed + verdict"; the verdict line stays last (docs and
# callers read the last line).
rc=0
out="$(export DRILL_T0=$((SECONDS - 7)) DRILL_BACKEND=sqlite; drill_end "SELFTEST DRILL")" || rc=1
last="$(tail -1 <<<"$out")"
[ "$last" = "SELFTEST DRILL PASSED" ] || rc=1
grep -qE '^    elapsed: [0-9]+s \(backend: sqlite\)$' <<<"$out" || rc=1
check "drill_end prints 'elapsed: Ns (backend: ...)' before the PASSED line (got: $(tr '\n' '|' <<<"$out"))" "$rc"

# --- 6. recovery sheet reader / one-time password parser, API login (PILOT-PG-DRILLS-NOV-1) --------------
# The texts are the shapes the commands print (placeholders, not real secrets).
sample_sheet="$WORK/sheet.txt"
printf '%s\n' 'KEYORIX ADMIN RECOVERY SHEET' '============================' 'Key id:     RK-00000000 (generation 1)' '' \
    'Recovery key:' '  AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-' '  GGGGG-HHHHH-JJJJJ-KKKKK-LL' '' \
    'Use: keyorix-server admin recover-admin --user <admin> --recovery-key -' >"$sample_sheet"
sample_otp_out="$(printf '%s\n' 'Recovered admin account: admin (user id 1).' 'One-time password (shown once -- copy it now):' \
    '  Abcdefghij0123456789' 'Expires: 2026-11-23T01:20:48Z (UTC). After that, login with it is refused.')"
rc=0
got_key="$(read_recovery_sheet "$sample_sheet")"
[ "$got_key" = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH-JJJJJ-KKKKK-LL" ] || rc=1
printf '%s\n' 'Recovered admin account: admin (user id 1).' >"$WORK/not-a-sheet.txt"
[ -z "$(read_recovery_sheet "$WORK/not-a-sheet.txt")" ] || rc=1
check "read_recovery_sheet joins the two key lines of a sheet and finds nothing in other text (got '$got_key')" "$rc"

# rotate_recovery_key asks for a sheet outside the instance directory, prints the key and removes the
# sheet; when rotate fails it fails too and leaves no sheet.
rc=0
mkdir -p "$DRILL_DIR/inst"
# shellcheck disable=SC2329  # called by rotate_recovery_key
inst_admin() { # <name> recovery-key rotate --recovery-key-file <sheet>
    [ "$2 $3 $4" = "recovery-key rotate --recovery-key-file" ] || return 9
    case "$5" in "$DRILL_DIR/inst"/*) return 8 ;; esac
    cp "$sample_sheet" "$5"
    echo "Recovery key stored (key id RK-00000000, generation 1). Recovery sheet: $5"
}
got_key="$(rotate_recovery_key inst)" || rc=1
[ "$got_key" = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH-JJJJJ-KKKKK-LL" ] || rc=1
[ -z "$(ls -A "$DRILL_DIR/.recovery-sheets")" ] || rc=1
# shellcheck disable=SC2329  # called by rotate_recovery_key
inst_admin() { echo "recovery-key rotate: refused"; return 1; }
if (rotate_recovery_key inst) >"$WORK/rk.out" 2>&1; then rc=1; fi
[ -z "$(ls -A "$DRILL_DIR/.recovery-sheets")" ] || rc=1
check "rotate_recovery_key returns the key from a sheet outside the instance and removes the sheet (got '$got_key')" "$rc"

rc=0
got_otp="$(parse_one_time_password "$sample_otp_out")"
[ "$got_otp" = "Abcdefghij0123456789" ] || rc=1
[ -z "$(parse_one_time_password "$(cat "$sample_sheet")")" ] || rc=1
check "parse_one_time_password takes the line after the heading, nothing without one (got '$got_otp')" "$rc"

# api_login against a stubbed curl: MFA account (login -> challenge -> verify -> token) and an
# account without MFA (login -> token); the header file is 0600 and no body file is left behind.
if command -v jq >/dev/null; then
    mkdir -p "$DRILL_DIR/inst"
    # shellcheck disable=SC2329  # called by api_login
    curl() {
        case "${*: -1}" in
        */auth/login) if [ -n "${STUB_MFA:-}" ]; then echo '{"data":{"mfa_required":true,"mfa_challenge":"chal-1"}}'; else echo '{"data":{"token":"tok-nomfa"}}'; fi ;;
        */auth/mfa/verify) echo '{"data":{"token":"tok-mfa"}}' ;;
        *) echo "unexpected curl: $*" >&2; return 1 ;;
        esac
    }
    printf 444444 >"$WORK/code.CCCC"
    rc=0
    STUB_MFA=1 api_login inst 1 admin pw CCCC "$WORK/hdr.mfa" || rc=1
    api_login inst 1 alice pw - "$WORK/hdr.nomfa" || rc=1
    [ "$(cat "$WORK/hdr.mfa")" = "Authorization: Bearer tok-mfa" ] || rc=1
    [ "$(cat "$WORK/hdr.nomfa")" = "Authorization: Bearer tok-nomfa" ] || rc=1
    [ "$(stat -c %a "$WORK/hdr.mfa" 2>/dev/null || stat -f %Lp "$WORK/hdr.mfa")" = "600" ] || rc=1
    [ ! -e "$DRILL_DIR/inst/login.body" ] || rc=1
    check "api_login writes a 0600 bearer header for MFA and non-MFA accounts and leaves no body file" "$rc"
    unset -f curl
else
    echo "NOTE: no jq on this host, the api_login case did not run (the drills themselves need jq)"
fi

# --- 3. no echo|printf ... | grep -q in the drill scripts --------------------------------------
rc=0
hits="$(grep -nE '\|[[:space:]]*grep[[:space:]]+-[a-zA-Z]*q' "$HERE"/*.sh | grep -v 'selftest.sh' || true)"
if [ -n "$hits" ]; then
    echo "$hits"
    echo "use: out=\"\$(cmd)\" then grep -q... <<<\"\$out\" (here-string) instead of cmd | grep -q..."
    rc=1
fi
check "no 'cmd | grep -q' under scripts/drills" "$rc"

# --- 3b. no script redefines totp_fresh --------------------------------------------------------
# lib.sh's is per account. A script that sources lib.sh and defines its own copy silently shadows it
# (sqlite-to-pg-check.sh did, with a comment that claimed lib.sh kept one code for the whole run).
# Every way bash lets you define it: `totp_fresh() {`, `totp_fresh () {`, `function totp_fresh {`,
# `function totp_fresh() {`, each optionally indented. A call (`totp_fresh "$s"`) is not a definition.
# totp_shadows <files...>: the files other than lib.sh that define it.
totp_shadows() {
    grep -lE '^[[:space:]]*(function[[:space:]]+totp_fresh([[:space:]]|\(|$)|totp_fresh[[:space:]]*\(\))' "$@" 2>/dev/null | grep -v '/lib\.sh$' || true
}
rc=0
shadow="$(totp_shadows "$HERE"/*.sh "$HERE"/../migrate/*.sh "$HERE"/../pg-migration-proof/*.sh)"
[ -z "$shadow" ] || { echo "redefines totp_fresh: $shadow"; rc=1; }
check "no script under drills/migrate/pg-migration-proof shadows lib.sh's totp_fresh" "$rc"

# the detector itself: each definition form is found, a call is not, and lib.sh's own (current-form)
# definition stays excluded
mkdir -p "$WORK/shadow"
printf 'totp_fresh() {\n  :\n}\n' >"$WORK/shadow/plain.sh"
printf 'totp_fresh () {\n  :\n}\n' >"$WORK/shadow/space.sh"
printf 'function totp_fresh {\n  :\n}\n' >"$WORK/shadow/function.sh"
printf 'function totp_fresh() {\n  :\n}\n' >"$WORK/shadow/function-paren.sh"
printf 'f() {\n    totp_fresh() {\n      :\n    }\n}\n' >"$WORK/shadow/indented.sh"
printf '\tfunction  totp_fresh  {\n\t:\n}\n' >"$WORK/shadow/indented-function.sh"
# shellcheck disable=SC2016 # fixture text, not an expansion
printf 'x="$(totp_fresh "$s")"\n    totp_fresh "$s"\n' >"$WORK/shadow/call-only.sh"
cp "$HERE/lib.sh" "$WORK/shadow/lib.sh"
for f in plain space function function-paren indented indented-function; do
    rc=0
    [ "$(totp_shadows "$WORK/shadow/$f.sh")" = "$WORK/shadow/$f.sh" ] || { echo "not detected: $f.sh"; rc=1; }
    check "shadow detector finds the '$f' definition form" "$rc"
done
rc=0
[ -z "$(totp_shadows "$WORK/shadow/call-only.sh")" ] || { echo "a call was reported as a definition"; rc=1; }
check "shadow detector ignores a call of totp_fresh" "$rc"
rc=0
grep -qE '^totp_fresh\(\) \{' "$WORK/shadow/lib.sh" || { echo "lib.sh no longer defines totp_fresh in the form 'totp_fresh() {'"; rc=1; }
[ -z "$(totp_shadows "$WORK/shadow/lib.sh")" ] || { echo "lib.sh's own definition was reported"; rc=1; }
check "shadow detector excludes lib.sh's own definition" "$rc"

# --- 6. release-qa/scenario_version_skip_postgres.sh keeps working on the v0.96+ init template ---
# It talks plain HTTP to a server started from `admin init`'s config, which since v0.96.0 has TLS,
# security.require_transport_tls and security.require_mfa on: the server then never became
# healthy (UPGRADE-V097-DRILL-NOV-1). It also cd's per phase, so relative binary paths broke.
# Static, because the scenario needs two release binaries; the scenario itself was run red
# (before) and green (after) against v0.96.3 -> v0.97.0.
rc=0
vs="$HERE/../release-qa/scenario_version_skip_postgres.sh"
# shellcheck disable=SC2016 # the patterns are grep -E text, not shell expansions
for pat in "require_transport_tls" "require_mfa\): true" "/\^    tls:/" 'abspath "\$1"'; do
    grep -qE "$pat" "$vs" || { echo "scenario_version_skip_postgres.sh lacks: $pat"; rc=1; }
done
check "scenario_version_skip_postgres.sh neutralizes the init template's TLS/MFA and absolutizes binaries" "$rc"

# --- 7. pg_empty_schema stays quiet: its SQL silences the per-table DROP CASCADE notices --------
rc=0
grep -qE "local sql='SET client_min_messages = warning; DROP SCHEMA" "$HERE/lib.sh" \
    || { echo "lib.sh pg_empty_schema does not set client_min_messages"; rc=1; }
check "pg_empty_schema silences the DROP SCHEMA CASCADE notices" "$rc"

# --- 8. srv_refused and key-rotation.sh leg E (RUNBOOK-PG-DRILLS-DEC-1) ---------------------------
# Leg E drills the PostgreSQL-only rows of key-rotation-runbook.md (epoch fence, stale host, older
# admin binary); its building block is srv_refused: a startup refusal is an EXIT before /health, and a
# server that becomes healthy where a refusal was expected fails the drill. Stub server binaries and a
# stub curl, no server: green (exits at once, its log is left for grep) and red (healthy: fails).
# shellcheck disable=SC2034  # read by srv_refused (drill_begin sets it in a real drill)
DRILL_BOOTSTRAP_TOKEN=selftest-token
mkdir -p "$DRILL_DIR/ref/certs"
: >"$DRILL_DIR/ref/certs/server.crt"
printf '#!/bin/sh\necho "refusing to start: stub"\nexit 78\n' >"$WORK/stub-refuse.sh"
printf '#!/bin/sh\nexec sleep 30\n' >"$WORK/stub-healthy.sh"
chmod +x "$WORK/stub-refuse.sh" "$WORK/stub-healthy.sh"
# shellcheck disable=SC2329  # called by srv_refused
curl() { return 1; }
rc=0
(srv_refused ref 1 "$WORK/stub-refuse.sh") >/dev/null 2>&1 || rc=1
grep -qF 'refusing to start: stub' "$DRILL_DIR/ref/server.log" || rc=1
[ ! -f "$DRILL_DIR/ref/server.pid" ] || rc=1
check "srv_refused returns 0 for a server that exits before it is healthy and leaves its log" "$rc"
# shellcheck disable=SC2329  # called by srv_refused
curl() { return 0; }
rc=0
(srv_refused ref 1 "$WORK/stub-healthy.sh") >"$WORK/healthy.out" 2>&1 && rc=1
# it must fail for THE reason (a server that became healthy), not for any other error
grep -qF 'became healthy where a startup refusal was expected' "$WORK/healthy.out" || { cat "$WORK/healthy.out"; rc=1; }
[ ! -f "$DRILL_DIR/ref/server.pid" ] || rc=1
check "srv_refused fails (and stops the server) when it becomes healthy where a refusal was expected" "$rc"
unset -f curl

rc=0
for pat in 'E\. PostgreSQL-only rows' 'DRILL_PG_DSN_FILE3' 'DRILL_OLD_SERVER_BIN' 'srv_refused' 'rotating:\*' 'drill_skip sqlite "E:'; do
    grep -qE "$pat" "$HERE/key-rotation.sh" || { echo "key-rotation.sh lacks: $pat"; rc=1; }
done
check "key-rotation.sh keeps leg E (fence, stale host, older admin binary) behind the PostgreSQL switch, with SKIP lines" "$rc"

# --- 9. restart-chain.sh keeps its contract (RESTART-CHAIN-DRILL-1) ---------------------------------
# The drill needs two real binaries, so it cannot run here: pin what makes it honest. The first
# start must mint the deployment id and the second load it (DEPLOYBIND-3); the plan digest it
# confirms with comes from the plan run (a skipped plan leaves no digest and the drill fails); a plan
# refused as "not bound to a deployment id" is a failure (bound_check), never a skip or a pass; the
# modified row must read BROKEN offline and online before any restart; and the crash leg completes
# through --resume-seal.
rc=0
# shellcheck disable=SC2016 # the patterns are grep -E text, not shell expansions
for pat in 'plan_digest "\$DRILL_DIR/rc-plan.log"' 'fail "the plan does not print its digest"' \
    'did not mint the deployment id' 'did not load the deployment id' 'not bound to a deployment id' \
    'bound_check "\$DRILL_DIR/rc-plan.log"' 'bound_check "\$DRILL_DIR/rc2-plan.log"' \
    'offline 1 "\$DRILL_DIR/offline-broken.log"' 'wait_status broken 60' '--confirm --plan "\$DIGEST"' \
    'offline 7' 'wait_status restarted 60' '--resume-seal "\$RSEAL"' 'no-anchor-dir-acknowledged' \
    'RESTART-CHAIN DRILL'; do
    grep -qE -- "$pat" "$HERE/restart-chain.sh" || { echo "restart-chain.sh lacks: $pat"; rc=1; }
done
check "restart-chain.sh keeps the mint/load checks, plan digest, bound_check, BROKEN-before-restart and --resume-seal steps" "$rc"

# --- 10. upgrade.sh: the DRILL_OLD_MAY_START probe reads only the old binary's log ---------------------
# srv_start appends and the new binary logs "schema epoch" on every start, so the probe's grep is
# vacuous unless server.log is truncated first. The line right after the MAY_START test must do it.
rc=0
branch="$(grep -A3 'DRILL_OLD_MAY_START:-}" = "1"' "$HERE/upgrade.sh" || true)"
# shellcheck disable=SC2016 # the pattern is grep text, not a shell expansion
grep -qF ': >"$DRILL_DIR/$INST/server.log"' <<<"$branch" \
    || { echo "upgrade.sh does not truncate server.log in the DRILL_OLD_MAY_START branch"; rc=1; }
check "upgrade.sh truncates server.log before the DRILL_OLD_MAY_START probe" "$rc"

# --- 11. DRILL_OLD_MAY_START is honoured only when the two binaries share a schema epoch -------------
# upgrade.sh reads the old epoch from the pre-upgrade backup's MANIFEST.json and the new one from the
# new binary's startup log. Fixtures: real tar.gz archives with MANIFEST.json as the first entry.
mkdir -p "$WORK/epoch"
epoch_archive() { # <epoch> <out>
    printf '{"schema_epoch": %s, "tables": []}\n' "$1" >"$WORK/epoch/MANIFEST.json"
    tar -czf "$2" -C "$WORK/epoch" MANIFEST.json
}
epoch_log() { # <epoch> <out>
    printf "2026/12/31 INFO: audit durability: standard\nSchema compatibility floor: re-checked every 1m0s (x); this binary's schema epoch is %s\n" "$1" >"$2"
}
epoch_archive 21 "$WORK/epoch/old21.tar.gz"
epoch_log 21 "$WORK/epoch/new21.log"
epoch_log 22 "$WORK/epoch/new22.log"
: >"$WORK/epoch/new-none.log"
may_start_gate() { # <archive> <newlog>: the exact calls upgrade.sh makes; exits like fail on a mismatch
    (drill_require_same_epoch "$(drill_backup_epoch "$1")" "$(drill_log_epoch "$2")") >"$WORK/epoch/gate.out" 2>&1
}
rc=0
may_start_gate "$WORK/epoch/old21.tar.gz" "$WORK/epoch/new21.log" || rc=1
check "MAY_START gate passes when old and new epoch match (21 = 21)" "$rc"
rc=0
if may_start_gate "$WORK/epoch/old21.tar.gz" "$WORK/epoch/new22.log"; then rc=1; fi
grep -qF 'schema epochs differ (old binary 21, new binary 22)' "$WORK/epoch/gate.out" || rc=1
check "MAY_START gate aborts with a clear message when the epochs differ (21 vs 22)" "$rc"
rc=0
if may_start_gate "$WORK/epoch/old21.tar.gz" "$WORK/epoch/new-none.log"; then rc=1; fi
check "MAY_START gate aborts when the new binary's epoch cannot be read" "$rc"
rc=0
if may_start_gate "$WORK/epoch/missing.tar.gz" "$WORK/epoch/new21.log"; then rc=1; fi
check "MAY_START gate aborts when the old backup's epoch cannot be read" "$rc"
rc=0
# shellcheck disable=SC2016 # the pattern is grep text, not a shell expansion
grep -qF 'drill_require_same_epoch "$old_epoch" "$new_epoch"' "$HERE/upgrade.sh" \
    || { echo "upgrade.sh does not call drill_require_same_epoch in the DRILL_OLD_MAY_START branch"; rc=1; }
check "upgrade.sh checks the epochs before honouring DRILL_OLD_MAY_START" "$rc"

# --- 9. sqlite-to-pg-check.sh refusal legs check WHY a restore was refused (MIGRATE-SCRIPTS-TAILS-2) ---
# The plain-restore legs against a non-empty target used to check only `restore` exiting non-zero, so a
# restore that died of a bad DSN passed. require_refusal_text is extracted from the script (it runs a
# whole migration, so it cannot be sourced) and run against fake restore logs: the real refusal text
# passes; an unrelated error that also exits 1, and an empty log, fail the leg. `fail` is stubbed to
# exit like lib.sh's.
pgc="$HERE/../migrate/sqlite-to-pg-check.sh"
sed -n '/^require_refusal_text() {/,/^}/p' "$pgc" >"$WORK/refusal-helper.sh"
rc=0
[ -s "$WORK/refusal-helper.sh" ] || { echo "sqlite-to-pg-check.sh has no require_refusal_text"; rc=1; }
check "sqlite-to-pg-check.sh defines require_refusal_text" "$rc"
fake_restore() { # <log> <message>: a restore that exits 1 after printing <message>
    printf '%s\n' "$2" >"$1"
    return 1
}
refusal_leg() { # <log>: the leg's shape against a fake restore log; exits like fail on a wrong reason
    (
        # shellcheck disable=SC2329 # called by the extracted helper
        fail() { echo "FAILED: $*"; exit 1; }
        # shellcheck disable=SC1091 # extracted just above
        source "$WORK/refusal-helper.sh"
        require_refusal_text "$1" 'already has .* table' "refusal does not say the target already has tables"
    ) >"$WORK/refusal-leg.out" 2>&1
}
fake_restore "$WORK/refusal-good.log" "Error: target Postgres database already has 3 table(s) -- restore refuses to overwrite it" || true
rc=0
refusal_leg "$WORK/refusal-good.log" || rc=1
check "refusal leg passes on the real non-empty-target refusal text" "$rc"
fake_restore "$WORK/refusal-bad-dsn.log" "Error: open storage: dial tcp 127.0.0.1:1: connect: connection refused" || true
rc=0
if refusal_leg "$WORK/refusal-bad-dsn.log"; then rc=1; fi
grep -q 'FAILED: refusal does not say' "$WORK/refusal-leg.out" || rc=1
check "refusal leg FAILS when the restore exits 1 with an unrelated error (bad DSN)" "$rc"
: >"$WORK/refusal-empty.log"
rc=0
if refusal_leg "$WORK/refusal-empty.log"; then rc=1; fi
check "refusal leg FAILS when the restore exits 1 with no output" "$rc"
# every plain-restore leg against a populated target goes through the helper with the same pattern:
# refusal_legs (non-empty target, second restore, other keys) and populated_target_legs
rc=0
n="$(grep -cF "require_refusal_text \"\$log\" 'already has .* table'" "$pgc" || true)"
[ "$n" -ge 4 ] || { echo "expected >= 4 legs calling require_refusal_text with 'already has .* table', found $n"; rc=1; }
check "sqlite-to-pg-check.sh: all four plain-restore refusal legs check the refusal text" "$rc"

[ "$FAILS" -eq 0 ] || { echo "drills selftest: $FAILS case(s) failed"; exit 1; }
echo "drills selftest: all cases green"
