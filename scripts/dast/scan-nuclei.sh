#!/usr/bin/env bash
# Nuclei DAST scan of the PostgreSQL-backed Keyorix instance, in two passes,
# each of which has to prove it worked before its result counts:
#
#   pass A (daily, unauthenticated): the server root and web UI with the broad
#     HTTP template set, and the operations openapi.yaml declares public (taken
#     from each operation's `security`, never a hand list) with the API set.
#   pass B (weekly by default, authenticated as the provisioned viewer): every
#     bearer GET operation outside /auth/ and /system/, path ids filled with
#     real ids, declared query parameters on the URL, with the -dast fuzzers and
#     the exposure/token/misconfig templates. GET only, so nothing is created,
#     changed or deleted on the target.
#
# Every run of nuclei also scans a planted weakness (nuclei/control-server.py,
# a throwaway container on the scan network). A run that does not report it,
# exits non-zero, hits the wall-clock limit, errors on too many requests, or
# (pass B) gets mostly 401s is FAILED: the script alerts, exits 1, moves its
# files to results/failed/ and writes no results/nuclei-*.sarif, so neither
# create-issues.sh nor the intake ever reads a failed run as a clean one.
# Control results go to results/control/ only.
#
# Usage: scan-nuclei.sh [--pass a|b|all]
#   default: pass A, plus pass B when NUCLEI_PASS_B=always, or =weekly (the
#   default) and today is NUCLEI_PASS_B_WEEKDAY (date +%u, default 7).
#
# Tuning (environment or .env): NUCLEI_PASS_TIMEOUT (wall clock per pass,
# default 45m), NUCLEI_RATE (requests/s, default 150), NUCLEI_CONCURRENCY
# (default 25), NUCLEI_REQUEST_TIMEOUT (s, default 10), NUCLEI_MAX_ERROR_PCT
# (default 10), NUCLEI_MAX_401_PCT (pass B, default 20).
#
# The viewer token (pass B) is minted here, lives in shell variables, in the
# 0600 header files lib-http.sh uses, and for the length of pass B in one nuclei
# secret file (-sf) in a mktemp -d directory mounted read-only into the
# container. It is never on an argv, in the container env, in a log line or in
# results/; responses are dumped only into an in-memory status counter
# (nuclei_filter_output), requests never (no -debug-req). A grep for the token
# over the stage backs this up, on the normal path and on an abort, and fails
# the pass unless it read every file and found nothing.
#
# The token is not the only secret pass B can write down. A template that
# matches a secret pattern in the viewer's response keeps the matched value in
# the JSONL's `extracted-results` (-or does not touch it), so that field is
# stripped from every run-b-* file (nuclei_strip_extracted) and the run
# directory is closed to 0700 once the scan is over, published or failed. What
# stays on disk is the finding itself: template id, URL, severity.
set -euo pipefail
WORKDIR="$(cd "$(dirname "$0")" && pwd)"
NUCLEI_DIR="$WORKDIR/nuclei"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOCKFILE="$WORKDIR/dast.lock"
RESULTS="$WORKDIR/results"
HB_LOG="$RESULTS/heartbeat.log"
START_TS="$(date -u +%FT%TZ)"
SCAN_SHA=""

if [ -f "$WORKDIR/.env" ]; then
    set -a
    # shellcheck source=/dev/null
    . "$WORKDIR/.env"
    set +a
fi
# shellcheck source=/dev/null
. "$WORKDIR/lib-alert.sh"
# shellcheck source=/dev/null
. "$WORKDIR/lib-http.sh"
# shellcheck source=/dev/null
. "$NUCLEI_DIR/lib-nuclei.sh"

KEYORIX_HOST_URL="${KEYORIX_HOST_URL:-http://localhost:8080}"
KEYORIX_SCAN_URL="${KEYORIX_SCAN_URL:-http://keyorix:8080}"
DAST_NETWORK="${DAST_NETWORK:-keyorix-dast_default}"
SCANNER_IMAGE="${SCANNER_IMAGE:-keyorix-scanner:latest}"
SCANNER_UID="${ZAP_CONTAINER_UID:-1000}"
NUCLEI_PASS_TIMEOUT="${NUCLEI_PASS_TIMEOUT:-45m}"
NUCLEI_RATE="${NUCLEI_RATE:-150}"
NUCLEI_CONCURRENCY="${NUCLEI_CONCURRENCY:-25}"
NUCLEI_REQUEST_TIMEOUT="${NUCLEI_REQUEST_TIMEOUT:-10}"
NUCLEI_MAX_ERROR_PCT="${NUCLEI_MAX_ERROR_PCT:-10}"
NUCLEI_MAX_401_PCT="${NUCLEI_MAX_401_PCT:-20}"
NUCLEI_PASS_B="${NUCLEI_PASS_B:-weekly}"
NUCLEI_PASS_B_WEEKDAY="${NUCLEI_PASS_B_WEEKDAY:-7}"
NUCLEI_LIVENESS_INTERVAL="${NUCLEI_LIVENESS_INTERVAL:-60}"
CONTROL_NAME="${NUCLEI_CONTROL_NAME:-dast-nuclei-control}"
CONTROL_URL="${NUCLEI_CONTROL_URL:-http://$CONTROL_NAME:8099}"
CONTROL_HOSTPORT="${CONTROL_URL#*://}"
CONTROL_HOSTPORT="${CONTROL_HOSTPORT%%/*}"
SCAN_HOSTPORT="${KEYORIX_SCAN_URL#*://}"
SCAN_HOSTPORT="${SCAN_HOSTPORT%%/*}"
FIXTURE_NAME="dast-nuclei-fixture"

PASSES=""
case "${1:-}" in
    --pass)
        case "${2:-}" in
            a) PASSES="a" ;; b) PASSES="b" ;; all) PASSES="a b" ;;
            *) echo "usage: $0 [--pass a|b|all]" >&2; exit 2 ;;
        esac ;;
    "")
        PASSES="a"
        if [ "$NUCLEI_PASS_B" = "always" ] \
            || { [ "$NUCLEI_PASS_B" = "weekly" ] && [ "$(date +%u)" = "$NUCLEI_PASS_B_WEEKDAY" ]; }; then
            PASSES="a b"
        fi ;;
    *) echo "usage: $0 [--pass a|b|all]" >&2; exit 2 ;;
esac
PASS_SECS="$(nuclei_duration_secs "$NUCLEI_PASS_TIMEOUT")" || {
    echo "NUCLEI_PASS_TIMEOUT=$NUCLEI_PASS_TIMEOUT is not a duration (45m, 2h, 600)" >&2
    exit 2
}

STAGE=""
AUTH_TMP=""
LIVENESS_PID=""
CONTROL_STARTED=0
RUN_CONTAINER=""
FINISHED=0
VIEWER_TOKEN=""
ADMIN_TOKEN=""
FAILURES=()

log() { echo "[$(date -u +%FT%TZ)] $*"; }

# close_stage: before the stage leaves its working place, strip the values pass
# B's templates extracted from the viewer's responses out of its JSONL and close
# the directory to every other user (it was 0777 for the scanner uid).
close_stage() {
    local f
    for f in "$STAGE"/run-b-*.jsonl; do
        [ -e "$f" ] || continue
        nuclei_strip_extracted "$f"
    done
    chmod 0700 "$STAGE"
}

# stage_token_grep: grep's exit status for the viewer token in $STAGE (0 found,
# 1 not found, 2 unreadable file or other error). The pattern goes to grep on a
# pipe, never on its argv.
stage_token_grep() {
    grep -rqF -f <(printf '%s\n' "$VIEWER_TOKEN") "$STAGE"
}

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
    local rc=$?
    # An abort finish() did not see (set -e, a signal) is a failure too: alert,
    # keep what was written under results/failed/, publish nothing.
    if [ "$FINISHED" != 1 ]; then
        [ "$rc" -ne 0 ] || rc=1
        if [ -n "$STAGE" ] && [ -d "$STAGE" ]; then
            # The abort may have skipped pass B's leak check. AUTH_TMP is set from
            # the moment the token is written until that check has run, so the
            # token may be in the stage: check here, and drop the pass B files
            # unless grep read everything and found nothing.
            if [ -n "$AUTH_TMP" ] && [ -n "$VIEWER_TOKEN" ]; then
                leak_rc=0
                stage_token_grep || leak_rc=$?
                if [ "$leak_rc" != 1 ]; then
                    find "$STAGE" -type f -name 'run-b-*' -delete
                    echo "# pass B files deleted: the viewer token appeared in the stage or the leak check could not read it all (grep exit $leak_rc)" >> "$STAGE/summary.txt"
                fi
            fi
            echo "# FAILED: aborted (exit $rc) outside the verdict logic" >> "$STAGE/summary.txt"
            close_stage || true
            mv "$STAGE" "$RESULTS/failed/$(basename "$STAGE" | sed 's/^\.//')" 2>/dev/null || true
        fi
        dast_alert "nuclei scan FAILED (sha=${SCAN_SHA:-unknown}): aborted (exit $rc) -- nothing published"
    fi
    if [ -n "$LIVENESS_PID" ]; then kill "$LIVENESS_PID" 2>/dev/null || true; fi
    if [ -n "$RUN_CONTAINER" ]; then docker rm -f "$RUN_CONTAINER" >/dev/null 2>&1 || true; fi
    if [ "$CONTROL_STARTED" = 1 ]; then docker rm -f "$CONTROL_NAME" >/dev/null 2>&1 || true; fi
    if [ -n "$AUTH_TMP" ]; then rm -rf "$AUTH_TMP"; fi
    unset VIEWER_TOKEN ADMIN_TOKEN
    echo "$(date -u +%FT%TZ) scan=nuclei start=$START_TS end=$(date -u +%FT%TZ) exit=$rc sha=${SCAN_SHA:-unknown}" >> "$HB_LOG"
    exit "$rc"
}
trap cleanup EXIT

# fail_now REASON: a failure before any scan could run. Same handling as a
# failed pass: alert, files to results/failed/, exit 1.
fail_now() {
    FAILURES+=("$1")
    finish
}

mkdir -p "$RESULTS" "$RESULTS/control" "$RESULTS/failed"
# zap user (UID 1000) writes nuclei's output -- dir must be world-writable
chmod 777 "$RESULTS"

# Exclusive lock -- ZAP waits while nuclei scans, and the src refresh/rebuild
# below cannot race another scan's rebuild. Released as soon as the last pass
# ends, before results are published and issues filed.
exec 9>"$LOCKFILE"
flock -x 9

SCAN_SHA="$("$WORKDIR/refresh-src.sh")"
STAGE="$RESULTS/.nuclei-$TIMESTAMP-$SCAN_SHA"
mkdir -p "$STAGE"
chmod 777 "$STAGE"
SUMMARY="$STAGE/summary.txt"
echo "# nuclei scan sha=$SCAN_SHA started=$START_TS passes=$PASSES rate=$NUCLEI_RATE concurrency=$NUCLEI_CONCURRENCY pass_timeout=${PASS_SECS}s" > "$SUMMARY"

# finish: publish a run whose every pass succeeded, or fail it. Never returns.
finish() {
    FINISHED=1
    if [ -n "$LIVENESS_PID" ]; then kill "$LIVENESS_PID" 2>/dev/null || true; LIVENESS_PID=""; fi
    if [ "$CONTROL_STARTED" = 1 ]; then docker rm -f "$CONTROL_NAME" >/dev/null 2>&1 || true; CONTROL_STARTED=0; fi
    flock -u 9 || true
    exec 9>&-
    local base="nuclei-$TIMESTAMP-$SCAN_SHA"
    if [ "${#FAILURES[@]}" -gt 0 ]; then
        printf '# FAILED: %s\n' "${FAILURES[@]}" >> "$SUMMARY"
        close_stage
        mv "$STAGE" "$RESULTS/failed/$base"
        dast_alert "nuclei scan FAILED (sha=$SCAN_SHA): $(nuclei_join ';' "${FAILURES[@]}") -- nothing published, see results/failed/$base/summary.txt"
        exit 1
    fi
    shopt -s nullglob
    local runs=("$STAGE"/run-*.jsonl)
    shopt -u nullglob
    nuclei_split_control "$CONTROL_URL" "$STAGE/control.jsonl" "${runs[@]}" > "$STAGE/findings.jsonl"
    nuclei_jsonl_to_sarif < "$STAGE/findings.jsonl" > "$STAGE/nuclei.sarif"
    mv "$STAGE/control.jsonl" "$RESULTS/control/nuclei-control-$TIMESTAMP-$SCAN_SHA.jsonl"
    local sarif="$RESULTS/$base.sarif" findings
    findings="$(jq '.runs[0].results | length' "$STAGE/nuclei.sarif")"
    echo "# OK: findings=$findings (control results in results/control/)" >> "$SUMMARY"
    mv "$STAGE/nuclei.sarif" "$sarif.part"
    close_stage
    mv "$STAGE" "$RESULTS/$base-run"
    # Last: the only step that creates a name create-issues.sh and the intake read.
    mv "$sarif.part" "$sarif"
    log "nuclei done (sha=$SCAN_SHA): $findings finding(s) -> $sarif; per-pass numbers in results/$base-run/summary.txt"
    if [ -x "$WORKDIR/create-issues.sh" ]; then
        "$WORKDIR/create-issues.sh" "$sarif" "-"
    fi
    exit 0
}

# ── Inputs ────────────────────────────────────────────────────────────────
if ! curl -sf "$KEYORIX_HOST_URL/openapi.yaml" -o "$STAGE/openapi.yaml"; then
    fail_now "could not fetch $KEYORIX_HOST_URL/openapi.yaml"
fi
nuclei_ops "$STAGE/openapi.yaml" > "$STAGE/ops.txt"
OPS_PUBLIC="$(awk '$3 == "public"' "$STAGE/ops.txt" | wc -l | tr -d ' ')"
OPS_BEARER="$(awk '$3 == "bearer"' "$STAGE/ops.txt" | wc -l | tr -d ' ')"
log "openapi.yaml: $OPS_PUBLIC public and $OPS_BEARER bearer operations"
if [ "$OPS_PUBLIC" -eq 0 ] || [ "$OPS_BEARER" -eq 0 ]; then
    fail_now "openapi.yaml parsed to $OPS_PUBLIC public / $OPS_BEARER bearer operations; refusing to scan a partial surface"
fi

mint_token() {
    local user="$1" pass="$2" body
    # The password reaches jq through its environment, never its argv (which
    # any local user can read in the process list).
    body="$(DAST_LOGIN_USER="$user" DAST_LOGIN_PASS="$pass" jq -nc '{username: env.DAST_LOGIN_USER, password: env.DAST_LOGIN_PASS}')"
    dast_post_json "$KEYORIX_HOST_URL/auth/login" "$body" -sf 2>/dev/null | jq -r '.data.token // empty'
}

if [[ " $PASSES " == *" b "* ]]; then
    # Minted before pass A: pass A's login templates can trip the per-IP auth
    # rate limit, and a session outlives the whole run (12h).
    : "${KEYORIX_ADMIN_USERNAME:?}" "${KEYORIX_ADMIN_PASSWORD:?}"
    : "${KEYORIX_TESTUSER_USERNAME:?run provision-testuser.sh once first}"
    : "${KEYORIX_TESTUSER_PASSWORD:?run provision-testuser.sh once first}"
    ADMIN_TOKEN="$(mint_token "$KEYORIX_ADMIN_USERNAME" "$KEYORIX_ADMIN_PASSWORD")"
    VIEWER_TOKEN="$(mint_token "$KEYORIX_TESTUSER_USERNAME" "$KEYORIX_TESTUSER_PASSWORD")"
    if [ -z "$ADMIN_TOKEN" ] || [ -z "$VIEWER_TOKEN" ]; then
        fail_now "could not mint tokens for pass B (admin_ok=$([ -n "$ADMIN_TOKEN" ] && echo yes || echo no) viewer_ok=$([ -n "$VIEWER_TOKEN" ] && echo yes || echo no))"
    fi
fi

# ── Control ───────────────────────────────────────────────────────────────
docker rm -f "$CONTROL_NAME" >/dev/null 2>&1 || true
if ! docker run -d --rm --pull never --name "$CONTROL_NAME" --network "$DAST_NETWORK" \
    -v "$NUCLEI_DIR:/control:ro" -e CONTROL_UPSTREAM="$KEYORIX_SCAN_URL" \
    --entrypoint python3 "$SCANNER_IMAGE" /control/control-server.py >/dev/null; then
    fail_now "could not start the control container"
fi
CONTROL_STARTED=1
control_up=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if docker run --rm --pull never --network "$DAST_NETWORK" --entrypoint python3 "$SCANNER_IMAGE" \
        -c "import urllib.request; urllib.request.urlopen('$CONTROL_URL/health', timeout=3)" >/dev/null 2>&1; then
        control_up=1
        break
    fi
    sleep 2
done
[ "$control_up" = 1 ] || fail_now "control container did not answer on $CONTROL_URL/health"

# ── One nuclei run ────────────────────────────────────────────────────────
# run_nuclei LABEL DEADLINE CONTROL_TEMPLATE AUTH NUCLEI_ARGS...: scan
# $STAGE/run-LABEL-targets.txt; record its numbers and verdict in $SUMMARY and
# any failure in FAILURES. AUTH=1 mounts the secret file and counts statuses.
run_nuclei() {
    local label="$1" deadline="$2" control_tpl="$3" auth="$4"
    shift 4
    local now secs started rc stats requests errors templates matched targets
    now="$(date +%s)"
    secs=$((deadline - now))
    targets="$(wc -l < "$STAGE/run-$label-targets.txt" | tr -d ' ')"
    if [ "$secs" -le 0 ]; then
        echo "run=$label verdict=FAILED reason=pass-wall-clock-limit-reached-before-start" >> "$SUMMARY"
        FAILURES+=("$label: wall-clock limit reached before the run started")
        return 0
    fi
    local mounts=(-v "$STAGE:/work") extra=()
    if [ "$auth" = 1 ]; then
        mounts+=(-v "$AUTH_TMP:/auth:ro")
        # -rd: nuclei writes a curl command for each finding into the JSONL,
        # Authorization header included, unless the header is redacted.
        extra+=(-sf /auth/secret.yaml -rd Authorization -debug-resp)
    fi
    RUN_CONTAINER="dast-nuclei-$label-$TIMESTAMP"
    # -ni: no interactsh. Its out-of-band payloads would carry target URLs and
    # ids to public oast.* servers; the cost is the blind (OOB-only) templates.
    log "nuclei run $label: $targets targets, limit ${secs}s"
    started="$(date +%s)"
    set +e
    timeout --kill-after=30s "$secs" docker run --rm --pull never --name "$RUN_CONTAINER" \
        --network "$DAST_NETWORK" "${mounts[@]}" "$SCANNER_IMAGE" \
        nuclei -duc -nc -ni -no-mhe \
        -l "/work/run-$label-targets.txt" \
        "$@" "${extra[@]}" \
        -jsonl -or -o "/work/run-$label.jsonl" \
        -rate-limit "$NUCLEI_RATE" -concurrency "$NUCLEI_CONCURRENCY" -timeout "$NUCLEI_REQUEST_TIMEOUT" \
        -stats -sj -si 60 2>&1 \
        | nuclei_filter_output "$SCAN_HOSTPORT" "$STAGE/run-$label.status" \
        | tee "$STAGE/run-$label.log"
    rc="${PIPESTATUS[0]}"
    set -e
    docker rm -f "$RUN_CONTAINER" >/dev/null 2>&1 || true
    RUN_CONTAINER=""
    local duration=$(( $(date +%s) - started ))
    stats="$(nuclei_stats_last "$STAGE/run-$label.log")"
    requests="$(nuclei_stat "$stats" requests)"
    errors="$(nuclei_stat "$stats" errors)"
    templates="$(nuclei_stat "$stats" templates)"
    matched="$(nuclei_stat "$stats" matched)"
    local control="MISSING" reasons=()
    if nuclei_control_found "$STAGE/run-$label.jsonl" "$CONTROL_URL" "$control_tpl"; then control="found"; fi
    case "$rc" in
        0) ;;
        124 | 137) reasons+=("wall-clock limit (${secs}s) hit") ;;
        *) reasons+=("nuclei exited $rc") ;;
    esac
    [ -n "$stats" ] || reasons+=("no stats line")
    [ "$templates" -gt 0 ] 2>/dev/null || reasons+=("no templates loaded")
    [ "$requests" -gt 0 ] 2>/dev/null || reasons+=("no requests sent")
    local err_pct=0
    if [ "$requests" -gt 0 ] 2>/dev/null; then
        err_pct=$((errors * 100 / requests))
        [ "$err_pct" -le "$NUCLEI_MAX_ERROR_PCT" ] || reasons+=("error share ${err_pct}% > ${NUCLEI_MAX_ERROR_PCT}%")
    fi
    [ "$control" = "found" ] || reasons+=("control ($control_tpl on $CONTROL_URL) not found")
    local status_note="statuses=not-counted"
    if [ "$auth" = 1 ]; then
        local total s401 s403 s2xx pct401=0
        total="$(nuclei_count "$STAGE/run-$label.status" total)"
        s401="$(nuclei_count "$STAGE/run-$label.status" s401)"
        s403="$(nuclei_count "$STAGE/run-$label.status" s403)"
        s2xx="$(nuclei_count "$STAGE/run-$label.status" s2xx)"
        if [ "${total:-0}" -gt 0 ]; then
            pct401=$((s401 * 100 / total))
            [ "$pct401" -le "$NUCLEI_MAX_401_PCT" ] || reasons+=("mostly 401: ${pct401}% of $total target responses > ${NUCLEI_MAX_401_PCT}%")
        else
            reasons+=("no target responses counted")
        fi
        status_note="target_responses=${total:-0} 2xx=${s2xx:-0} 401=${s401:-0} 403=${s403:-0} 401_pct=$pct401"
    fi
    local verdict="ok"
    if [ "${#reasons[@]}" -gt 0 ]; then
        verdict="FAILED"
        FAILURES+=("$label: $(nuclei_join ',' "${reasons[@]}")")
    fi
    echo "run=$label verdict=$verdict rc=$rc duration_s=$duration targets=$targets templates=$templates requests=$requests errors=$errors error_pct=$err_pct matched=$matched control=$control $status_note${reasons[*]:+ reasons=\"$(nuclei_join ',' "${reasons[@]}")\"}" >> "$SUMMARY"
    log "nuclei run $label: $verdict (${duration}s, $requests requests, control $control)"
}

# ── Pass A: unauthenticated ───────────────────────────────────────────────
if [[ " $PASSES " == *" a "* ]]; then
    deadline=$(( $(date +%s) + PASS_SECS ))
    printf '%s\n' "$KEYORIX_SCAN_URL/" "$KEYORIX_SCAN_URL/swagger/" "$CONTROL_URL" > "$STAGE/run-a-root-targets.txt"
    { nuclei_public_targets "$STAGE/ops.txt" "$KEYORIX_SCAN_URL"; echo "$CONTROL_URL"; } > "$STAGE/run-a-api-targets.txt"
    # Root and UI: every HTTP template of low severity and up, except DoS.
    run_nuclei a-root "$deadline" git-config 0 -pt http -severity low,medium,high,critical -etags dos
    # Public operations: the API-relevant tags (the full set on 13 URLs is
    # ~240k requests, too slow for the limit at a rate the target shares).
    run_nuclei a-api "$deadline" git-config 0 -tags auth,token,jwt,exposure,misconfig,sqli,xss,ssrf -severity low,medium,high,critical -etags dos
fi

# ── Pass B: authenticated ─────────────────────────────────────────────────
admin_get() { dast_curl_bearer "$ADMIN_TOKEN" -sf "$KEYORIX_HOST_URL$1" 2>/dev/null; }
admin_post() { dast_post_json_bearer "$ADMIN_TOKEN" "$KEYORIX_HOST_URL$1" "$2" -sf 2>/dev/null; }

# fixture_id COLLECTION CREATE_JSON: id of the item named $FIXTURE_NAME in
# COLLECTION, created with CREATE_JSON if absent. Cheap, idempotent, reused on
# every run.
fixture_id() {
    local coll="$1" create="$2" id
    id="$(admin_get "$coll" | jq -r --arg n "$FIXTURE_NAME" 'first(.data | .. | objects | select(.name? == $n) | .id | tostring) // empty' 2>/dev/null)"
    if [ -z "$id" ]; then
        id="$(admin_post "$coll" "$create" | jq -r '.data.id // empty | tostring' 2>/dev/null)"
    fi
    printf '%s' "$id"
}

RESOLVE_CACHE=""
# resolve_id COLLECTION: the first id the admin sees in COLLECTION (cached).
# shellcheck disable=SC2329 # invoked by nuclei_fill_path
resolve_id() {
    local coll="$1" hit id
    hit="$(grep -F -m1 "$coll " "$RESOLVE_CACHE" 2>/dev/null | cut -d' ' -f2 || true)"
    if [ -n "$hit" ]; then [ "$hit" = "-" ] || printf '%s' "$hit"; return 0; fi
    id="$(admin_get "$coll" | nuclei_first_id || true)"
    echo "$coll ${id:--}" >> "$RESOLVE_CACHE"
    printf '%s' "$id"
}

# write_secret_file: nuclei's static bearer secret for the target and the
# control, readable by the scanner uid only (same policy as scan-zap-auth.sh).
write_secret_file() {
    if [[ ! $VIEWER_TOKEN =~ ^[A-Za-z0-9._~+/=-]+$ ]]; then
        fail_now "viewer token has characters outside [A-Za-z0-9._~+/=-]; refusing to write it into the nuclei secret file"
    fi
    AUTH_TMP="$(mktemp -d "${TMPDIR:-/tmp}/dast-nuclei-auth.XXXXXX")"
    chmod 0700 "$AUTH_TMP"
    (
        umask 077
        printf 'static:\n  - type: bearertoken\n    domains:\n      - %s\n      - %s\n    token: %s\n' \
            "$SCAN_HOSTPORT" "$CONTROL_HOSTPORT" "$VIEWER_TOKEN" > "$AUTH_TMP/secret.yaml"
    )
    if [ "$(id -u)" != "$SCANNER_UID" ]; then
        if ! { command -v setfacl >/dev/null 2>&1 \
            && setfacl -m "u:$SCANNER_UID:x" "$AUTH_TMP" \
            && setfacl -m "u:$SCANNER_UID:r" "$AUTH_TMP/secret.yaml"; }; then
            if [ "${NUCLEI_AUTH_ALLOW_WORLD_READ:-}" != "1" ]; then
                fail_now "cannot grant uid $SCANNER_UID read access to the nuclei secret file without widening it (no setfacl, script uid $(id -u)); install acl, run as uid $SCANNER_UID, or set NUCLEI_AUTH_ALLOW_WORLD_READ=1"
            fi
            log "WARNING: NUCLEI_AUTH_ALLOW_WORLD_READ=1: secret file 0644/0711 for pass B"
            chmod 0711 "$AUTH_TMP"
            chmod 0644 "$AUTH_TMP/secret.yaml"
        fi
    fi
    if ! docker run --rm --pull never -v "$AUTH_TMP:/auth:ro" --entrypoint test "$SCANNER_IMAGE" -r /auth/secret.yaml; then
        fail_now "scanner container cannot read the nuclei secret file (mount/uid/SELinux); not running pass B unauthenticated"
    fi
}

viewer_status() {
    dast_curl_bearer "$VIEWER_TOKEN" -s -o /dev/null -w '%{http_code}' "$KEYORIX_HOST_URL/api/v1/auth/profile" 2>/dev/null || echo 000
}

if [[ " $PASSES " == *" b "* ]]; then
    deadline=$(( $(date +%s) + PASS_SECS ))
    # Fixtures: one project (its seeded environments come with it), a secret in
    # it and a group, so the ids below resolve to real objects.
    project_id="$(fixture_id /api/v1/projects "$(jq -nc --arg n "$FIXTURE_NAME" '{name: $n, description: "nuclei pass B fixture"}')")"
    env_id=""
    if [ -n "$project_id" ]; then env_id="$(admin_get "/api/v1/projects/$project_id/environments" | nuclei_first_id || true)"; fi
    secret_id=""
    if [ -n "$env_id" ]; then
        secret_id="$(fixture_id "/api/v1/secrets?project_id=$project_id" \
            "$(jq -nc --arg n "$FIXTURE_NAME" --argjson p "$project_id" --argjson e "$env_id" \
                '{name: $n, value: "nuclei-fixture-not-a-secret", project_id: $p, environment_id: $e, type: "generic"}')")"
    fi
    group_id="$(fixture_id /api/v1/groups "$(jq -nc --arg n "$FIXTURE_NAME" '{name: $n}')")"
    log "pass B fixtures: project=${project_id:-none} environment=${env_id:-none} secret=${secret_id:-none} group=${group_id:-none}"

    RESOLVE_CACHE="$STAGE/resolve-cache.txt"
    : > "$RESOLVE_CACHE"
    : > "$STAGE/run-b-dast-targets.txt"
    skipped=0
    while read -r path query; do
        [ -n "$path" ] || continue
        if ! filled="$(nuclei_fill_path "$path" resolve_id)"; then
            skipped=$((skipped + 1))
            echo "$path" >> "$STAGE/b-skipped-ops.txt"
            continue
        fi
        echo "$KEYORIX_SCAN_URL$filled$(nuclei_query_string "$query")" >> "$STAGE/run-b-dast-targets.txt"
    done < <(nuclei_bearer_get_ops "$STAGE/ops.txt")
    b_ops="$(wc -l < "$STAGE/run-b-dast-targets.txt" | tr -d ' ')"
    log "pass B: $b_ops GET operations with real ids, $skipped skipped (no id to fill; listed in b-skipped-ops.txt)"
    echo "# pass B: get_ops=$b_ops skipped_no_id=$skipped" >> "$SUMMARY"
    sed 's/?.*$//' "$STAGE/run-b-dast-targets.txt" > "$STAGE/run-b-tpl-targets.txt"
    echo "$CONTROL_URL/b/items?q=1" >> "$STAGE/run-b-dast-targets.txt"
    echo "$CONTROL_URL/b" >> "$STAGE/run-b-tpl-targets.txt"
    unset ADMIN_TOKEN

    write_secret_file
    [ "$(viewer_status)" = 200 ] || fail_now "viewer token rejected before pass B started"
    (
        while :; do
            echo "$(date -u +%FT%TZ) $(viewer_status)" >> "$STAGE/b-liveness.txt"
            sleep "$NUCLEI_LIVENESS_INTERVAL"
        done
    ) &
    LIVENESS_PID=$!

    run_nuclei b-dast "$deadline" sqli-error-based 1 -dast -t dast/vulnerabilities/
    # b-tpl looks for secrets in each operation's own response. Only the
    # token-exposure templates (every severity: most are info) plus the control;
    # path-probing templates would re-scan the same origin a-root covers, once
    # per operation (about 870k requests on the 10.5.x templates).
    # generic-tokens is excluded: it matches field names ("secret_id", "key")
    # that every response of a secrets manager's API carries.
    run_nuclei b-tpl "$deadline" git-config 1 -t http/exposures/tokens/ -t http/exposures/configs/git-config.yaml -eid generic-tokens -etags dos

    kill "$LIVENESS_PID" 2>/dev/null || true
    LIVENESS_PID=""
    echo "$(date -u +%FT%TZ) $(viewer_status)" >> "$STAGE/b-liveness.txt"
    # Backstop for -rd: the token must not be in any file this run wrote. Only
    # grep's exit 1 ("read everything, no match") is clean: 0 is a leak, and 2
    # (a file it could not open, say one the container uid wrote 0600) means
    # the check did not cover the stage, so it is a failure too.
    leak_rc=0
    stage_token_grep || leak_rc=$?
    if [ "$leak_rc" = 0 ]; then
        find "$STAGE" -type f -name 'run-b-*' -delete
        FAILURES+=("b: the viewer token appeared in nuclei's output; pass B files deleted")
    elif [ "$leak_rc" != 1 ]; then
        find "$STAGE" -type f -name 'run-b-*' -delete
        FAILURES+=("b: the token leak check could not read every file in the stage (grep exit $leak_rc); pass B files deleted")
    fi
    bad_probe="$(awk '$2 != "200" { print; exit }' "$STAGE/b-liveness.txt")"
    if [ -n "$bad_probe" ]; then
        FAILURES+=("b: viewer token stopped working during the pass (first bad probe: $bad_probe)")
    fi
    rm -rf "$AUTH_TMP"
    AUTH_TMP=""
fi

finish
