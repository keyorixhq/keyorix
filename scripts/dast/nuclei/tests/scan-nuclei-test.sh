#!/usr/bin/env bash
# scripts/dast/nuclei/tests/scan-nuclei-test.sh -- case matrix for
# scripts/dast/scan-nuclei.sh with fake docker, nuclei, curl, timeout and flock
# on PATH (no scan host, no network). Each case copies the DAST scripts into a
# fresh directory with a stub refresh-src.sh and a create-issues.sh that only
# records its call, runs scan-nuclei.sh, and checks the exit code, what reached
# results/ and whether issues were filed:
#
#   zero-findings   control found, nothing else       -> exit 0, empty SARIF, issues step runs
#   findings        control and one real finding      -> exit 0, SARIF has the finding, not the control
#   no-control      control not reported              -> exit 1, nothing published, alert
#   empty-templates nuclei loaded no templates        -> exit 1
#   crash           nuclei exits 2                    -> exit 1
#   timeout         wall-clock limit hit              -> exit 1
#   errors          error share above the limit       -> exit 1
#   mostly-401      pass B answered mostly 401        -> exit 1
#   token-expired   token dies during pass B          -> exit 1
#   token-leak      token in nuclei's output          -> exit 1, pass B files deleted
#   unreadable      a stage file grep cannot open     -> exit 1, pass B files deleted (grep exit 2 is not "clean")
#   abort-after-b   set -e abort after the b-tpl run   -> exit 1, the leak check still ran, token not under results/
#   extracted       b-tpl matched a secret value      -> exit 0, the value in no file under results/ (also on a
#                                                        failed and an aborted run), run directory 0700
#   no-spec         openapi.yaml unreachable          -> exit 1 before any scan
#
# plus: no password or token on the argv of any process the script starts
# (every external command is wrapped by an argv logger), the lock is released before the
# issues step, and (needs python3, else skipped) control-server.py goes red
# when the target is down or the token is wrong.
#
# Usage: scripts/dast/nuclei/tests/scan-nuclei-test.sh   (from anywhere)
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dast="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
if [ -n "${KEEP_WORK:-}" ]; then echo "work: $work"; else trap 'rm -rf "$work"' EXIT; fi
my_uid="$(id -u)"

pass=0
fail=0
ok() { pass=$((pass + 1)); }
bad() {
    fail=$((fail + 1))
    printf 'FAIL: %s\n' "$1" >&2
}
check() { # check DESC COMMAND...
    local d="$1"
    shift
    if "$@"; then ok; else bad "$d"; fi
}

TOKEN="tok$(printf 'a1b2c3d4%.0s' 1 2 3 4 5 6 7)"
ADMIN_PW="adminPw-7f3e9c1d"
VIEWER_PW="viewerPw-2b8a6e4f"

# ── Fakes ──────────────────────────────────────────────────────────────────
mkdir -p "$work/bin"

cat > "$work/bin/timeout" <<'EOF'
#!/usr/bin/env bash
printf "%s\n" "timeout $*" >> "$ARGV_LOG"
# fake timeout: drop options and the duration, run the rest; FAKE_NUCLEI=timeout
# makes the nuclei run "hit the limit" (124) instead.
while [ "${1#-}" != "$1" ]; do shift; done
shift
if [ "${FAKE_NUCLEI:-}" = "timeout" ]; then exit 124; fi
exec "$@"
EOF

cat > "$work/bin/flock" <<'EOF'
#!/usr/bin/env bash
printf "%s\n" "flock $*" >> "$ARGV_LOG"
echo "flock $*" >> "$FAKE_LOG"
EOF

cat > "$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
printf "%s\n" "curl $*" >> "$ARGV_LOG"
# fake curl for the target's host port: the spec, login, the admin collection
# reads and creates, and the viewer liveness probe.
out="" fmt="" url="" hdrfile=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        -w) fmt="$2"; shift ;;
        -H) case "$2" in @*) hdrfile="${2#@}" ;; esac; shift ;;
        -X | --data-binary | -K | -d) shift ;;
        http*) url="$1" ;;
    esac
    shift
done
[ -n "$hdrfile" ] && cat >/dev/null 2>&1 </dev/null
body="" code=200
case "$url" in
    */openapi.yaml)
        if [ "${FAKE_SPEC:-ok}" = "down" ]; then exit 7; fi
        cp "$FAKE_SPEC_FILE" "$out"; exit 0 ;;
    */auth/login) body="{\"data\":{\"token\":\"$FAKE_TOKEN\"}}" ;;
    */api/v1/auth/profile)
        n=$(($(cat "$FAKE_DIR/profile-calls" 2>/dev/null || echo 0) + 1))
        echo "$n" > "$FAKE_DIR/profile-calls"
        code=200
        if [ "${FAKE_TOKEN_DIES_AFTER:-0}" -gt 0 ] && [ "$n" -gt "$FAKE_TOKEN_DIES_AFTER" ]; then code=401; fi ;;
    */api/v1/projects/*/environments) body='{"data":[{"id":3,"name":"development"}]}' ;;
    *) body='{"data":[{"id":5,"name":"dast-nuclei-fixture"}]}' ;;
esac
if [ -n "$out" ] && [ "$out" != /dev/null ]; then printf '%s' "$body" > "$out"; fi
if [ -n "$fmt" ]; then printf '%s' "$code"; elif [ "$out" = "" ]; then printf '%s' "$body"; fi
EOF

cat > "$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
printf "%s\n" "docker $*" >> "$ARGV_LOG"
# fake docker: records every argv to FAKE_LOG; `run ... nuclei` plays the
# scenario in FAKE_NUCLEI against the mounted /work directory.
echo "docker $*" >> "$FAKE_LOG"
[ "$1" = "run" ] || exit 0
shift
stage="" list="" outf="" auth=0 isnuclei=0
while [ $# -gt 0 ]; do
    case "$1" in
        -v) case "$2" in *:/work) stage="${2%:/work}" ;; esac; shift ;;
        -l) list="$2"; shift ;;
        -o) outf="$2"; shift ;;
        -sf) auth=1; shift ;;
        nuclei) isnuclei=1 ;;
    esac
    shift
done
[ "$isnuclei" = 1 ] || exit 0
label="$(basename "$list" -targets.txt)"; label="${label#run-}"
jsonl="$stage/$(basename "$outf")"
: > "$jsonl"
ctl_tpl=git-config
[ "$label" = b-dast ] && ctl_tpl=sqli-error-based
templates=40 requests=200 errors=0
case "${FAKE_NUCLEI:-ok}" in
    ok | findings | mostly-401 | token-leak | unreadable | abort-after-b | big-output | slow)
        echo "{\"template-id\":\"$ctl_tpl\",\"host\":\"dast-nuclei-control\",\"matched-at\":\"http://dast-nuclei-control:8099/x\",\"info\":{\"name\":\"ctl\",\"severity\":\"medium\"}}" >> "$jsonl" ;;
esac
case "${FAKE_NUCLEI:-ok}" in
    findings) [ "$label" = a-api ] && echo '{"template-id":"planted-finding","host":"keyorix","matched-at":"http://keyorix:8080/api/v1/version","info":{"name":"Planted","severity":"high"}}' >> "$jsonl" ;;
    token-leak) [ "$label" = b-tpl ] && echo "{\"template-id\":\"x\",\"matched-at\":\"http://keyorix:8080/\",\"curl-command\":\"Bearer $FAKE_TOKEN\"}" >> "$jsonl" ;;
    # token in b-tpl's output, then a directory where the script appends its
    # post-run liveness probe: that write fails and set -e aborts the script
    # between the b-tpl run and the leak check
    abort-after-b) [ "$label" = b-tpl ] && {
        [ -n "${FAKE_NO_TOKEN:-}" ] || echo "{\"template-id\":\"x\",\"matched-at\":\"http://keyorix:8080/\",\"curl-command\":\"Bearer $FAKE_TOKEN\"}" >> "$jsonl"
        # the liveness loop (1 s interval) can recreate the file between the rm
        # and the mkdir: retry until the path is a directory
        until [ -d "$stage/b-liveness.txt" ]; do rm -f "$stage/b-liveness.txt"; mkdir "$stage/b-liveness.txt" 2>/dev/null; done; } ;;
    # a file the container uid wrote 0600: the script's grep cannot open it
    unreadable) [ "$label" = b-tpl ] && { printf '%s\n' "$FAKE_TOKEN" > "$stage/run-b-tpl.dump"; chmod 000 "$stage/run-b-tpl.dump"; } ;;
    empty-templates) templates=0; requests=0 ;;
    errors) errors=150 ;;
esac
# FAKE_EXTRACTED=VALUE: each pass B run reports a finding whose extracted-results
# hold VALUE (a secret a template matched in the viewer's response)
if [ -n "${FAKE_EXTRACTED:-}" ] && [ "${label#b-}" != "$label" ]; then
    echo "{\"template-id\":\"leaky-$label\",\"host\":\"keyorix\",\"matched-at\":\"http://keyorix:8080/api/v1/projects/5\",\"info\":{\"name\":\"Leaky\",\"severity\":\"high\"},\"extracted-results\":[\"$FAKE_EXTRACTED\"]}" >> "$jsonl"
fi
echo "[INF] Templates loaded for current scan: $templates"
# big-output: several pipe buffers of progress lines before the stats line, so the
# docker | filter | tee pipeline has to keep draining. slow: the stats line comes
# late, after the scan script's own liveness loop has ticked more than once.
if [ "${FAKE_NUCLEI:-ok}" = big-output ]; then
    pad="$(head -c 200 /dev/zero | tr '\0' 'x')"
    i=0
    while [ "$i" -lt 3000 ]; do
        printf '[INF] progress %s %s\n' "$i" "$pad"
        i=$((i + 1))
    done
fi
[ "${FAKE_NUCLEI:-ok}" = slow ] && sleep 3
if [ "$auth" = 1 ]; then
    st=200
    [ "${FAKE_NUCLEI:-ok}" = mostly-401 ] && st=401
    for i in 1 2 3 4 5; do
        printf '[DBG] [t] Dumped HTTP response http://keyorix:8080/api/v1/x%s\n\nHTTP/1.1 %s X\nContent-Type: application/json\n\n[{"secret":"body-must-not-be-logged"}]\n' "$i" "$st"
    done
    printf '[DBG] [t] Dumped HTTP response http://dast-nuclei-control:8099/b\n\nHTTP/1.1 401 X\n\n'
    # FAKE_BULK=N: N more dumped responses (~150 bytes each), written as fast as the
    # reader takes them: a reader that stops reading early kills this writer with SIGPIPE.
    if [ "${FAKE_BULK:-0}" -gt 0 ]; then
        awk -v n="$FAKE_BULK" 'BEGIN { for (i = 0; i < n; i++) printf "[DBG] [t] Dumped HTTP response http://keyorix:8080/api/v1/bulk%d\n\nHTTP/1.1 200 X\nContent-Type: application/json\n\n[{\"secret\":\"body-must-not-be-logged\"}]\n", i }'
    fi
    # FAKE_SLOW=1: the same kind of output trickled out, with a response dump and
    # its status line each split across two writes and a pause in between.
    if [ "${FAKE_SLOW:-0}" = 1 ]; then
        for i in 1 2 3 4; do
            printf '[DBG] [t] Dumped HTTP response http://keyorix:8080/api/v1/slow%s' "$i"
            sleep 0.3
            printf '\n\nHTTP/1.1 2'
            sleep 0.3
            printf '00 X\n\n[{"secret":"body-must-not-be-logged"}]\n'
        done
    fi
fi
echo "{\"duration\":\"0:00:01\",\"errors\":\"$errors\",\"matched\":\"1\",\"requests\":\"$requests\",\"templates\":\"$templates\"}"
[ "${FAKE_NUCLEI:-ok}" = crash ] && exit 2
exit 0
EOF
chmod +x "$work/bin/"*

# Every other external command the script may run gets an argv logger in
# front of it, so the no-secret-on-argv check sees every process, not only the
# fakes. (Arguments of shell builtins and functions never reach a process.)
mkdir -p "$work/argv"
for c in jq awk grep sed find mktemp chmod mv cp rm cat date tr wc sort uniq tail head \
    setfacl id sleep basename dirname mkdir tee cut env python3 test touch ls stat xargs; do
    real="$(command -v "$c" 2>/dev/null)" || continue
    case "$real" in /*) ;; *) continue ;; esac
    # shellcheck disable=SC2016 # $* and $ARGV_LOG belong to the wrapper
    printf '#!/bin/sh\nprintf "%%s\\n" "%s $*" >> "$ARGV_LOG"\nexec %s "$@"\n' "$c" "$real" > "$work/argv/$c"
    chmod +x "$work/argv/$c"
done

cat > "$work/spec.yaml" <<'EOF'
openapi: 3.0.3
paths:
  /health:
    get:
      summary: public
  /auth/login:
    post:
      summary: public
  /api/v1/projects:
    get:
      security: [{bearerAuth: []}]
      parameters:
        - {name: include_deleted, in: query}
    post:
      security: [{bearerAuth: []}]
  /api/v1/projects/{id}:
    get:
      security: [{bearerAuth: []}]
    delete:
      security: [{bearerAuth: []}]
  /auth/profile/x:
    get:
      security: [{bearerAuth: []}]
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
EOF

# run_case NAME PASS [VAR=VALUE...]: fresh copy of the DAST scripts, run once.
run_case() {
    local name="$1" passarg="$2"
    shift 2
    local d="$work/$name"
    mkdir -p "$d/dast/nuclei" "$d/fake"
    cp "$dast/scan-nuclei.sh" "$dast/lib-alert.sh" "$dast/lib-http.sh" "$d/dast/"
    cp "$dast/nuclei/lib-nuclei.sh" "$dast/nuclei/openapi-ops.awk" "$dast/nuclei/control-server.py" "$d/dast/nuclei/"
    printf '#!/usr/bin/env bash\necho abcdef123456\n' > "$d/dast/refresh-src.sh"
    printf '#!/usr/bin/env bash\necho "create-issues $*" >> "%s"\n' "$d/fake/log" > "$d/dast/create-issues.sh"
    chmod +x "$d/dast/"*.sh
    : > "$d/fake/log"
    (
        export PATH="$work/bin:$work/argv:$PATH" ARGV_LOG="$d/fake/argv" FAKE_LOG="$d/fake/log" FAKE_DIR="$d/fake" \
            FAKE_SPEC_FILE="$work/spec.yaml" FAKE_TOKEN="$TOKEN" \
            KEYORIX_ADMIN_USERNAME=admin KEYORIX_ADMIN_PASSWORD="$ADMIN_PW" \
            KEYORIX_TESTUSER_USERNAME=viewer KEYORIX_TESTUSER_PASSWORD="$VIEWER_PW" \
            NUCLEI_LIVENESS_INTERVAL=1 TMPDIR="$d/fake" ZAP_CONTAINER_UID="$my_uid"
        for kv in "$@"; do export "${kv?}"; done
        bash "$d/dast/scan-nuclei.sh" --pass "$passarg" > "$d/out.txt" 2>&1
        echo $? > "$d/rc"
    )
}

rc_of() { cat "$work/$1/rc"; }
published() { compgen -G "$work/$1/dast/results/nuclei-*.sarif" >/dev/null; }
failed_dir() { compgen -G "$work/$1/dast/results/failed/nuclei-*" >/dev/null; }
issues_called() { grep -q '^create-issues ' "$work/$1/fake/log"; }
summary_has() { grep -q -- "$2" "$work/$1/dast/results/"*/nuclei-*/summary.txt "$work/$1/dast/results/"nuclei-*-run/summary.txt 2>/dev/null; }
alerted() { grep -q 'DAST-ALERT: nuclei scan FAILED' "$work/$1/out.txt"; }
heartbeat_exit() { grep -q "scan=nuclei .* exit=$2 " "$work/$1/dast/results/heartbeat.log"; }
not() { ! "$@"; }

# expect_failed NAME REASON_REGEX
expect_failed() {
    local n="$1" why="$2"
    if [ "$(rc_of "$n")" != 1 ]; then
        # An exit other than 1 (141 is a SIGPIPE under pipefail) cannot be told from
        # the log alone: show what the script itself printed before it died.
        printf -- '--- %s: last lines of the scan script output (exit %s) ---\n' "$n" "$(rc_of "$n")" >&2
        tail -n 40 "$work/$n/out.txt" >&2 || true
    fi
    check "$n: exit 1 (got $(rc_of "$n"))" test "$(rc_of "$n")" = 1
    check "$n: no results/nuclei-*.sarif" not published "$n"
    check "$n: run kept under results/failed/" failed_dir "$n"
    check "$n: create-issues not called" not issues_called "$n"
    check "$n: DAST-ALERT raised" alerted "$n"
    check "$n: heartbeat exit=1" heartbeat_exit "$n" 1
    check "$n: reason '$why' in summary" summary_has "$n" "$why"
}

# ── Cases ──────────────────────────────────────────────────────────────────
run_case zero-findings all
n=zero-findings
check "$n: exit 0 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: SARIF published" published $n
check "$n: SARIF has 0 results" test "$(jq '.runs[0].results | length' "$work/$n/dast/results/"nuclei-*.sarif)" = 0
check "$n: control results kept apart" test -s "$(compgen -G "$work/$n/dast/results/control/nuclei-control-*.jsonl")"
check "$n: create-issues called with the SARIF" grep -q '^create-issues .*/results/nuclei-.*\.sarif -$' "$work/$n/fake/log"
check "$n: four runs recorded" test "$(grep -c '^run=.* verdict=ok' "$work/$n/dast/results/"nuclei-*-run/summary.txt)" = 4
check "$n: pass B counted target statuses" summary_has $n 'run=b-dast .*target_responses=5 2xx=5 401=0'
check "$n: requests and duration per run" summary_has $n 'run=a-root .*duration_s=[0-9]* .*requests=200'
check "$n: heartbeat exit=0" heartbeat_exit $n 0
check "$n: no failed dir" not failed_dir $n
check "$n: argv logger saw the jq and docker calls" grep -q '^jq .*' "$work/$n/fake/argv"
check "$n: argv logger saw the nuclei runs" grep -q '^docker run .* nuclei ' "$work/$n/fake/argv"
check "$n: token on no process argv" not grep -qF "$TOKEN" "$work/$n/fake/argv"
check "$n: admin password on no process argv" not grep -qF "$ADMIN_PW" "$work/$n/fake/argv"
check "$n: test-user password on no process argv" not grep -qF "$VIEWER_PW" "$work/$n/fake/argv"
check "$n: token in no results file" not grep -rqF "$TOKEN" "$work/$n/dast/results"
check "$n: response bodies not logged" not grep -rq 'body-must-not-be-logged' "$work/$n/out.txt" "$work/$n/dast/results"
check "$n: pass B = the 2 GET ops + control (no POST/DELETE, no /auth/)" test "$(grep -c . "$work/$n/dast/results/"nuclei-*-run/run-b-tpl-targets.txt)" = 3
check "$n: no /auth/ op in pass B" not grep -q '/auth/' "$work/$n/dast/results/"nuclei-*-run/run-b-tpl-targets.txt
check "$n: pass B ids filled from the fixture" grep -q 'http://keyorix:8080/api/v1/projects/5$' "$work/$n/dast/results/"nuclei-*-run/run-b-tpl-targets.txt
check "$n: query params put on the URL" grep -q 'projects?include_deleted=1$' "$work/$n/dast/results/"nuclei-*-run/run-b-dast-targets.txt
check "$n: public ops from the spec in pass A" grep -q 'http://keyorix:8080/auth/login$' "$work/$n/dast/results/"nuclei-*-run/run-a-api-targets.txt
lock_line=$(grep -n '^flock -u 9' "$work/$n/fake/log" | cut -d: -f1)
issues_line=$(grep -n '^create-issues' "$work/$n/fake/log" | cut -d: -f1)
check "$n: lock released before the issues step" test "${lock_line:-999}" -lt "${issues_line:-0}"

run_case findings a FAKE_NUCLEI=findings
n=findings
check "$n: exit 0" test "$(rc_of $n)" = 0
check "$n: SARIF has exactly the real finding" test "$(jq -r '[.runs[0].results[].ruleId] | join(",")' "$work/$n/dast/results/"nuclei-*.sarif)" = "planted-finding"
check "$n: finding carries its URL" test "$(jq -r '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' "$work/$n/dast/results/"nuclei-*.sarif)" = "http://keyorix:8080/api/v1/version"
check "$n: high maps to error (filed as High by create-issues)" test "$(jq -r '.runs[0].results[0].level' "$work/$n/dast/results/"nuclei-*.sarif)" = error

# The real create-issues.sh with the real accepted-exceptions.yaml, dry run: every
# severity from medium up is filed, and the accepted open /metrics page is not, but
# only that page, only at that severity.
ci="$work/create-issues"
mkdir -p "$ci/results"
cp "$dast/create-issues.sh" "$dast/accepted-exceptions.yaml" "$dast/lib-alert.sh" "$ci/"
nuclei_row() { printf '{"template-id":"%s","host":"keyorix","matched-at":"%s","info":{"name":"%s","severity":"%s"}}\n' "$1" "$2" "$1" "$3"; }
{
    nuclei_row t-low http://keyorix:8080/a low
    nuclei_row t-medium http://keyorix:8080/a medium
    nuclei_row t-high http://keyorix:8080/a high
    nuclei_row t-critical http://keyorix:8080/a critical
    nuclei_row prometheus-metrics http://keyorix:8080/metrics medium
} | (. "$dast/nuclei/lib-nuclei.sh" && nuclei_jsonl_to_sarif) > "$ci/results/nuclei-x-0123456789ab.sarif"
bash "$ci/create-issues.sh" --dry-run "$ci/results/nuclei-x-0123456789ab.sarif" - > "$ci/out" 2>&1 || true
for sev in medium high critical; do
    check "create-issues: $sev is filed" grep -q "would file: .*Nuclei/t-$sev:" "$ci/out"
done
check "create-issues: low is not filed" not grep -q 't-low' "$ci/out"
check "create-issues: open /metrics is an accepted exception" grep -q 'suppressed (accepted exception): .*prometheus-metrics' "$ci/out"
{
    nuclei_row prometheus-metrics http://keyorix:8080/api/v1/metrics medium
    nuclei_row prometheus-metrics http://keyorix:8080/metrics high
} | (. "$dast/nuclei/lib-nuclei.sh" && nuclei_jsonl_to_sarif) > "$ci/results/nuclei-y-0123456789ab.sarif"
bash "$ci/create-issues.sh" --dry-run "$ci/results/nuclei-y-0123456789ab.sarif" - > "$ci/out2" 2>&1 || true
check "create-issues: the same rule on another path is filed" grep -q 'would file: \[DAST\] Nuclei/prometheus-metrics' "$ci/out2"
check "create-issues: a higher severity is filed as escalated" grep -q 'exception risk escalated' "$ci/out2"
check "create-issues: nothing suppressed there" not grep -q 'suppressed (accepted exception): ' "$ci/out2"
check "$n: create-issues called" issues_called $n

run_case no-control a FAKE_NUCLEI=no-control
expect_failed no-control 'control (git-config on http://dast-nuclei-control:8099) not found'
run_case empty-templates a FAKE_NUCLEI=empty-templates
expect_failed empty-templates 'no templates loaded'
run_case crash a FAKE_NUCLEI=crash
expect_failed crash 'nuclei exited 2'
run_case timeout a FAKE_NUCLEI=timeout
expect_failed timeout 'wall-clock limit'
run_case errors a FAKE_NUCLEI=errors
expect_failed errors 'error share 75% > 10%'
run_case mostly-401 b FAKE_NUCLEI=mostly-401
expect_failed mostly-401 'mostly 401: 100% of 5 target responses'
run_case token-expired b FAKE_TOKEN_DIES_AFTER=1
expect_failed token-expired 'viewer token stopped working during the pass'
run_case token-leak b FAKE_NUCLEI=token-leak
expect_failed token-leak 'viewer token appeared in nuclei'
check "token-leak: pass B files deleted" not grep -rqF "$TOKEN" "$work/token-leak/dast/results"
if [ "$my_uid" != 0 ]; then # root reads a mode-000 file, so the case cannot exist
    run_case unreadable b FAKE_NUCLEI=unreadable
    expect_failed unreadable 'could not read every file'
    check "unreadable: pass B files deleted, the unreadable one too" test -z "$(find "$work/unreadable/dast/results" -name 'run-b-*' -type f)"
else
    echo "SKIP: unreadable-file case (running as root)"
fi
run_case abort-after-b b FAKE_NUCLEI=abort-after-b
expect_failed abort-after-b 'aborted (exit 1)'
check "abort-after-b: token in no results file (abort path ran the leak check)" not grep -rqF "$TOKEN" "$work/abort-after-b/dast/results"
check "abort-after-b: pass B files deleted" test -z "$(find "$work/abort-after-b/dast/results" -name 'run-b-*' -type f)"
check "abort-after-b: summary says why the files are gone" summary_has abort-after-b 'viewer token appeared'
# A value a secret-pattern template matched in a viewer response stays out of
# every file under results/, on a published run, a failed run and an aborted
# run alike, and the run directory is closed to other users.
EXTRACTED="EXTRACTED-SECRET-VALUE-9d41"
mode700() { test -n "$(find "$1" -maxdepth 0 -perm 700)"; }
run_case extracted b FAKE_EXTRACTED="$EXTRACTED"
n=extracted
check "$n: exit 0 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: extracted value in no file under results/" not grep -rqF "$EXTRACTED" "$work/$n/dast/results"
check "$n: both findings still published" test "$(jq '.runs[0].results | length' "$work/$n/dast/results/"nuclei-*.sarif)" = 2
check "$n: run-b-tpl.jsonl kept, minus the value" grep -q 'leaky-b-tpl' "$work/$n/dast/results/"nuclei-*-run/run-b-tpl.jsonl
check "$n: run directory is 0700" mode700 "$(compgen -G "$work/$n/dast/results/nuclei-*-run")"
run_case extracted-failed b FAKE_NUCLEI=mostly-401 FAKE_EXTRACTED="$EXTRACTED"
expect_failed extracted-failed 'mostly 401'
check "extracted-failed: extracted value in no file under results/" not grep -rqF "$EXTRACTED" "$work/extracted-failed/dast/results"
check "extracted-failed: failed run directory is 0700" mode700 "$(compgen -G "$work/extracted-failed/dast/results/failed/nuclei-*")"
run_case extracted-abort b FAKE_NUCLEI=abort-after-b FAKE_NO_TOKEN=1 FAKE_EXTRACTED="$EXTRACTED"
expect_failed extracted-abort 'aborted (exit 1)'
check "extracted-abort: extracted value in no file under results/" not grep -rqF "$EXTRACTED" "$work/extracted-abort/dast/results"
check "extracted-abort: failed run directory is 0700" mode700 "$(compgen -G "$work/extracted-abort/dast/results/failed/nuclei-*")"
run_case no-spec a FAKE_SPEC=down
expect_failed no-spec 'could not fetch'
check "no-spec: no nuclei run started" not grep -q ' nuclei ' "$work/no-spec/fake/log"
# The fake curl never reads stdin, so it is gone before the login JSON has been
# written. A body larger than a pipe buffer (here a ~90 KB password) makes the
# writer's SIGPIPE certain: before the fix mint_token's pipeline returned 141
# under pipefail and the scan died with exit 141 (the CI flake of 2026-12-30).
run_case login-stdin-unread b KEYORIX_ADMIN_PASSWORD="$(head -c 90000 /dev/zero | tr '\0' 'p')"
n=login-stdin-unread
check "$n: exit 0, not 141 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: SARIF published" published $n
check "$n: heartbeat exit=0" heartbeat_exit $n 0
# The other pipeline in the script carries nuclei's output: docker | filter | tee.
# Its writer must never see a closed pipe: a filter that stops reading early (or a
# consumer that dies) kills nuclei with SIGPIPE and the run reads "nuclei exited
# 141". A very large output (100k dumped responses, ~15 MB) and a slow writer (dumps
# split across writes with pauses) must both be read to the end and counted.
BULK=100000
run_case nuclei-big-output b FAKE_BULK=$BULK
n=nuclei-big-output
check "$n: exit 0 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: SARIF published" published $n
check "$n: heartbeat exit=0" heartbeat_exit $n 0
check "$n: every dumped response counted" summary_has $n "run=b-dast .*target_responses=$((BULK + 5)) 2xx=$((BULK + 5)) 401=0"
check "$n: response bodies not logged" not grep -rq 'body-must-not-be-logged' "$work/$n/out.txt" "$work/$n/dast/results"
run_case nuclei-slow-writer b FAKE_SLOW=1
n=nuclei-slow-writer
check "$n: exit 0 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: SARIF published" published $n
check "$n: heartbeat exit=0" heartbeat_exit $n 0
check "$n: every dumped response counted, split lines included" summary_has $n 'run=b-dast .*target_responses=9 2xx=9 401=0'
check "$n: response bodies not logged" not grep -rq 'body-must-not-be-logged' "$work/$n/out.txt" "$work/$n/dast/results"
# A nuclei run that prints far more than a pipe buffer, and one that is slow to
# print its stats: neither may change the verdict. (No red case: the run pipeline
# has no early-exit consumer, so these pin the green behaviour only.)
run_case big-output all FAKE_NUCLEI=big-output
n=big-output
check "$n: exit 0 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: SARIF published" published $n
check "$n: stats line recorded for every run" test "$(grep -c '^run=.* verdict=ok' "$work/$n/dast/results/"nuclei-*-run/summary.txt)" = 4
check "$n: the full progress output reached the run log" test "$(grep -c '^\[INF\] progress ' "$work/$n/dast/results/"nuclei-*-run/run-a-root.log)" = 3000
check "$n: heartbeat exit=0" heartbeat_exit $n 0
run_case slow a FAKE_NUCLEI=slow
n=slow
check "$n: exit 0 (got $(rc_of $n))" test "$(rc_of $n)" = 0
check "$n: SARIF published" published $n
check "$n: no failed dir" not failed_dir $n
check "$n: heartbeat exit=0" heartbeat_exit $n 0

# ── control-server.py against a fake target ────────────────────────────────
if command -v python3 >/dev/null 2>&1; then
    cat > "$work/upstream.py" <<'EOF'
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        good = self.headers.get("Authorization") == "Bearer good"
        code = 200 if self.path == "/health" or (self.path == "/api/v1/auth/profile" and good) else 401
        self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
s = HTTPServer(("127.0.0.1", 0), H)
print(s.server_port, flush=True)
s.serve_forever()
EOF
    free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
    python3 "$work/upstream.py" > "$work/up.port" &
    up_pid=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$work/up.port" ] && break; sleep 0.2; done
    up_port=$(cat "$work/up.port")
    ctl_port=$(free_port)
    CONTROL_PORT=$ctl_port CONTROL_UPSTREAM="http://127.0.0.1:$up_port" python3 "$dast/nuclei/control-server.py" &
    ctl_pid=$!
    ctl="http://127.0.0.1:$ctl_port"
    for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null "$ctl/health" && break; sleep 0.2; done
    code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
    # Header files, as the script itself passes a token: never on curl's argv.
    printf 'Authorization: Bearer good\n' > "$work/hdr-good"
    printf 'Authorization: Bearer wrong\n' > "$work/hdr-wrong"
    check "control: pass A answers while the target is up" test "$(code "$ctl/.git/config")" = 200
    check "control: good token gets the SQL error" test "$(code -H "@$work/hdr-good" "$ctl/b/items?q=1'")" = 500
    check "control: good token gets the token-gated git config" test "$(code -H "@$work/hdr-good" "$ctl/b/.git/config")" = 200
    check "control: wrong token is refused" test "$(code -H "@$work/hdr-wrong" "$ctl/b/items?q=1'")" = 401
    check "control: no token is refused" test "$(code "$ctl/b/.git/config")" = 401
    kill "$up_pid" 2>/dev/null
    wait "$up_pid" 2>/dev/null
    check "control: pass A goes red when the target is down" test "$(code "$ctl/.git/config")" = 503
    check "control: pass B goes red when the target is down" test "$(code -H "@$work/hdr-good" "$ctl/b/items?q=1'")" = 401
    kill "$ctl_pid" 2>/dev/null
    wait "$ctl_pid" 2>/dev/null
else
    echo "SKIP: control-server.py checks (no python3)"
fi

echo "scan-nuclei-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
