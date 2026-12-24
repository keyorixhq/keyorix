#!/usr/bin/env bash
# scripts/tls-matrix/run.sh -- the ADR-126 section 3 verifier matrix for the built-in
# private CA. Rerunnable; run it from anywhere, it needs only bash, Go and the
# verifiers it finds (a verifier it cannot run is reported NOT RUN with the reason,
# never PASS).
#
# What it does:
#   1. builds keyorix-server and the chain helper (scripts/tls-matrix/chains.go),
#   2. starts a REAL server: `admin init --certificates private-ca` with a DNS name and
#      an IP name, `admin encryption init`, `admin migrate`, then the server (SQLite,
#      loopback, root key discarded: no removable media here),
#   3. generates, from the product's own templates, the chains a healthy server never
#      presents (a leaf outside the name constraints, an extra unconstrained
#      intermediate under the issuer, an unknown CA) in two layouts: A = as shipped
#      (constraints on root and issuer), B = constraints on the root only; serves each
#      on its own loopback port,
#   4. runs every verifier against every case and writes results.tsv, matrix.md and
#      verdict.txt under the output directory.
#
# Usage: scripts/tls-matrix/run.sh [output-dir]      (default .scratch/tls-matrix)
# Env:   TLS_MATRIX_MACOS=1   also run `security verify-cert` (macOS only; reads the
#                             keychains, adds nothing to any keychain or trust store)
#        OPENSSL_BINS="a b"   OpenSSL binaries to run (default: openssl@3 from Homebrew
#                             if present, and `openssl` from PATH)
#        JAVA_BIN=<path>      java (default: PATH, then Homebrew openjdk)
#        TLS_MATRIX_SELFTEST=1  add `selftest-closed-port`: a reject row aimed at a port
#                             nothing listens on. It must come out INVALID and the
#                             verdict MATRIX FAIL for every verifier that ran (proves a
#                             harness error is never counted as a verifier rejection).
#        TLS_MATRIX_TOOLS=<dir>  toolchain of the Chromium and Firefox rows, made by
#                             scripts/tls-matrix/browser/setup.sh (default
#                             .scratch/tls-matrix-tools); without it both rows are NOT RUN.
#                             Python requests: put a venv that has it first on PATH.
#        REAL_PORT, GRPC_PORT, BASE_PORT   loopback ports (default 18126, 19126, 18130..)
# Exit:  0 MATRIX PASS, 1 MATRIX FAIL, 3 MATRIX INCOMPLETE (every row that ran passed,
#        some are NOT RUN).
#
# Verdict rule: layout A and real-server rows decide it. Layout B rows are
# informational: they show which verifiers enforce constraints carried only by the
# trust anchor, i.e. whether the two-level design is needed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
OUT_BASE="${1:-$REPO_ROOT/.scratch/tls-matrix}"
RUN_ID="run-$(date +%Y%m%d-%H%M%S)"
WORK="$OUT_BASE/$RUN_ID"
DNS_NAME="keyorix.matrix.test"
IP_NAME="192.0.2.10"
OTHER_NAME="other.example.com"
REAL_PORT="${REAL_PORT:-18126}"
GRPC_PORT="${GRPC_PORT:-19126}"
BASE_PORT="${BASE_PORT:-18130}"

log() { echo "[tls-matrix] $1${2:+ ($2)}" >&2; }
fail() { echo "[tls-matrix] FAILED: $*" >&2; exit 2; }

mkdir -p "$WORK"
log "output directory" "$WORK"

# every process this script starts ends by itself: `<TMO> <seconds> <cmd>`
if command -v timeout >/dev/null; then TMO=(timeout)
elif command -v gtimeout >/dev/null; then TMO=(gtimeout)
else TMO=(perl -e 'alarm shift; exec @ARGV'); fi

SERVER_BIN="$WORK/keyorix-server"
TM="$WORK/tlsmatrix"
log "building keyorix-server and the chain helper"
(cd "$REPO_ROOT" && go build -o "$SERVER_BIN" ./server && go build -o "$TM" scripts/tls-matrix/chains.go) \
    || fail "go build failed"

SRV_PID=""
CHAIN_PID=""
# shellcheck disable=SC2329 # run by the EXIT trap below
cleanup() {
    for p in "$SRV_PID" "$CHAIN_PID"; do
        if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi
    done
}
trap cleanup EXIT

# ---- 1. the real server ----------------------------------------------------------
SRV="$WORK/server"
mkdir -p "$SRV"
# not exported: only the $SERVER_BIN invocations below get it (never curl, java, python)
MASTER_PW="matrix-master-password-$$-${RANDOM}"
BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"
log "admin init --certificates private-ca --name $DNS_NAME --name $IP_NAME" "$SRV"
(cd "$SRV" && KEYORIX_MASTER_PASSWORD="$MASTER_PW" "$SERVER_BIN" admin init --config ./keyorix.yaml --certificates private-ca \
    --name "$DNS_NAME" --name "$IP_NAME" --root-key discard) >"$WORK/init.log" 2>&1 \
    || { tail -n 20 "$WORK/init.log" >&2; fail "admin init failed (see $WORK/init.log)"; }
# loopback bind and this run's own ports: the init config listens on 0.0.0.0:8080/9090
sed -i.bak -E -e "s/host: \"0\.0\.0\.0\"/host: \"127.0.0.1\"/" \
    -e "s/port: \"8080\"/port: \"$REAL_PORT\"/" -e "s/port: \"9090\"/port: \"$GRPC_PORT\"/" "$SRV/keyorix.yaml"
rm -f "$SRV/keyorix.yaml.bak"
grep -q "port: \"$REAL_PORT\"" "$SRV/keyorix.yaml" || fail "could not set the HTTP port in the generated config"
# the server (bootstrap token in its environment) must not listen beyond loopback
grep -q 'host: "127.0.0.1"' "$SRV/keyorix.yaml" || fail "could not set the loopback bind in the generated config"
if grep -q 'host: "0\.0\.0\.0"' "$SRV/keyorix.yaml"; then fail "the generated config still binds 0.0.0.0"; fi
(cd "$SRV" && KEYORIX_MASTER_PASSWORD="$MASTER_PW" "$SERVER_BIN" admin encryption init --config ./keyorix.yaml) >>"$WORK/init.log" 2>&1 || fail "encryption init failed (see $WORK/init.log)"
(cd "$SRV" && KEYORIX_MASTER_PASSWORD="$MASTER_PW" "$SERVER_BIN" admin migrate --config ./keyorix.yaml) >>"$WORK/init.log" 2>&1 || fail "migrate failed (see $WORK/init.log)"
log "starting keyorix-server on 127.0.0.1:$REAL_PORT (self-terminates after 60 minutes)"
(cd "$SRV" && KEYORIX_MASTER_PASSWORD="$MASTER_PW" KEYORIX_CONFIG_PATH=./keyorix.yaml KEYORIX_BOOTSTRAP_TOKEN="$BOOTSTRAP_TOKEN" \
    exec "${TMO[@]}" 3600 "$SERVER_BIN") >"$WORK/server.log" 2>&1 &
SRV_PID=$!
CA_PEM="$WORK/ca.pem"
for _ in $(seq 1 60); do
    if (cd "$SRV" && KEYORIX_MASTER_PASSWORD="$MASTER_PW" "$SERVER_BIN" admin tls status --ca-pem --config ./keyorix.yaml) >"$CA_PEM" 2>/dev/null && [ -s "$CA_PEM" ]; then break; fi
    sleep 0.5
done
[ -s "$CA_PEM" ] || { tail -n 20 "$WORK/server.log" >&2; fail "the server never created its private CA (see $WORK/server.log)"; }
for _ in $(seq 1 40); do
    if "$TM" goverify "$CA_PEM" "127.0.0.1:$REAL_PORT" localhost >/dev/null 2>&1; then break; fi
    sleep 0.5
done
"$TM" goverify "$CA_PEM" "127.0.0.1:$REAL_PORT" localhost >/dev/null 2>&1 \
    || { tail -n 20 "$WORK/server.log" >&2; fail "the server never answered TLS on $REAL_PORT (see $WORK/server.log)"; }
log "real server is up; CA written to $CA_PEM"
"$TM" fetch "127.0.0.1:$REAL_PORT" "$DNS_NAME" "$WORK/real" >/dev/null

# ---- 2. the generated chains ---------------------------------------------------------
CH="$WORK/chains"
mkdir -p "$CH"
"$TM" gen "$CH" "$DNS_NAME" "$IP_NAME"
log "serving the generated chains from port $BASE_PORT" "$CH"
"${TMO[@]}" 3600 "$TM" serve "$CH" "$BASE_PORT" >"$WORK/serve.log" 2>&1 &
CHAIN_PID=$!
want="$(wc -l <"$CH/manifest.tsv" | tr -d ' ')"
for _ in $(seq 1 40); do
    [ "$(wc -l <"$WORK/serve.log" | tr -d ' ')" -ge "$want" ] && break
    sleep 0.25
done
[ "$(wc -l <"$WORK/serve.log" | tr -d ' ')" -ge "$want" ] || fail "the chain server did not start (see $WORK/serve.log)"

# ---- 3. cases: id | trust | port | host | expect | scope | chain dir ----------------
CASES="$WORK/cases.tsv"
{
    printf 'real-dns\t%s\t%s\t%s\taccept\tgate\t%s\n' "$CA_PEM" "$REAL_PORT" "$DNS_NAME" "$WORK/real"
    printf 'real-ip\t%s\t%s\t%s\taccept\tgate\t%s\n' "$CA_PEM" "$REAL_PORT" "$IP_NAME" "$WORK/real"
    printf 'real-other-name\t%s\t%s\t%s\treject\tgate\t%s\n' "$CA_PEM" "$REAL_PORT" "$OTHER_NAME" "$WORK/real"
    printf 'real-unknown-ca\t%s\t%s\t%s\treject\tgate\t%s\n' "$CH/unknown-root.pem" "$REAL_PORT" "$DNS_NAME" "$WORK/real"
    while IFS=$'\t' read -r id idx layout _kind expect host; do
        scope=gate
        [ "$layout" = "B" ] && scope=info
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$CH/$id/root.pem" "$((BASE_PORT + idx))" "$host" "$expect" "$scope" "$CH/$id"
    done <"$CH/manifest.tsv"
    # self-test of the harness itself: a port nothing listens on. The verifier cannot
    # reach a TLS server, so the only honest outcome is INVALID (and MATRIX FAIL); a PASS
    # here means a harness error is being counted as a verifier rejection.
    if [ "${TLS_MATRIX_SELFTEST:-}" = "1" ]; then
        printf 'selftest-closed-port\t%s\t%s\t%s\treject\tgate\t%s\n' "$CA_PEM" "$((BASE_PORT + 90))" "$DNS_NAME" "$WORK/real"
    fi
} >"$CASES"

# ---- 4. verifiers --------------------------------------------------------------------
is_ip() { [[ "$1" =~ ^[0-9.]+$ || "$1" == *:* ]]; }
RAW="$WORK/results.raw.tsv"
: >"$RAW"
clean() { tr '\t\r\n' '   ' | cut -c1-200; }

# not_run <verifier> <version> <reason>
not_run() {
    printf '%s\t%s\t*\tgate\taccept/reject\tNOT RUN\t-\t%s\n' "$1" "$2" "$3" >>"$RAW"
    log "NOT RUN: $1: $3"
}

# browser_reject_kind <browser> <case id> <expect> <output>: a browser row is a reject only
# when the browser reports a certificate error, and for a case that must be refused it has
# to be the error the case is about (a name mismatch, an unknown issuer, a name-constraint
# violation, a path-length violation); a refusal for any other reason is not evidence
# about the case and the row becomes INVALID. A case that must be accepted counts any
# certificate error as a reject (the row then FAILs).
browser_reject_kind() {
    local b="$1" id="$2" expect="$3" out="$4" want detail=""
    grep -q '^reject: ' <<<"$out" || return 1
    [ "$expect" = accept ] && return 0
    case "$b:$id" in
    chromium:*other-name) want='ERR_CERT_COMMON_NAME_INVALID' ;;
    firefox:*other-name) want='SSL_ERROR_BAD_CERT_DOMAIN' ;;
    chromium:*unknown* | chromium:*noimport) want='ERR_CERT_AUTHORITY_INVALID' ;;
    firefox:*noimport) want='SEC_ERROR_UNKNOWN_ISSUER' ;;
    # Chromium reports a name-constraint or path-length refusal as ERR_CERT_INVALID; what
    # makes it the expected kind is the verifier's own reason from the net log, which
    # must be in the line
    chromium:*outside | chromium:*outside-ip) want='ERR_CERT_NAME_CONSTRAINT_VIOLATION|ERR_CERT_INVALID'; detail='Not permitted by name constraints' ;;
    chromium:*extra) want='ERR_CERT_AUTHORITY_INVALID|ERR_CERT_INVALID'; detail='max_path_length reached' ;;
    # Playwright's Firefox names only some NSS errors; the others arrive as SEC_ERROR_UNKNOWN.
    # So for these rows the kind is "an NSS certificate error", and the case-specific proof
    # is the pairing with A-control/B-control (same issuer and trust, only the leaf's names
    # or the extra intermediate differ). The page says so.
    firefox:*unknown* | firefox:*outside | firefox:*outside-ip | firefox:*extra) want='SEC_ERROR_[A-Z0-9_]+|SSL_ERROR_[A-Z0-9_]+|MOZILLA_PKIX_ERROR_[A-Z0-9_]+' ;;
    *) return 1 ;;
    esac
    grep -Eq "^reject: ($want):" <<<"$out" || return 1
    [ -z "$detail" ] && return 0
    grep -Fq "$detail" <<<"$out"
}

# rejected_by_verification <verifier-key> <exit code> <output> <case id> <expect>: succeeds
# only when the failure is the verifier refusing the certificate chain or name, not a
# connect error.
rejected_by_verification() {
    local key="$1" rc="$2" out="$3" id="${4:-}" expect="${5:-reject}"
    case "$key" in
    chromium | firefox) browser_reject_kind "$key" "$id" "$expect" "$out" ;;
    go) grep -Eq 'x509:|tls: failed to verify' <<<"$out" ;;
    openssl:*) grep -Eq 'verify error|certificate verify failed|Verify return code: [1-9]' <<<"$out" ;;
    curl) [ "$rc" -eq 60 ] || { [ "$rc" -eq 35 ] && grep -Eiq 'certificate|SSL' <<<"$out"; } ;;
    java) grep -Eq 'CertificateException|CertPathValidatorException|PKIX path|No subject alternative' <<<"$out" ;;
    python-*) grep -Eq 'SSLCertVerificationError|CertificateError|certificate verify failed' <<<"$out" ;;
    macos) grep -Eq 'Cert Verify Result|CSSMERR_' <<<"$out" ;;
    *) return 1 ;;
    esac
}

# run_one <verifier-key> <label> <version> <case line fields...>
run_one() {
    local key="$1" label="$2" ver="$3" id="$4" trust="$5" port="$6" host="$7" expect="$8" scope="$9" chain="${10}"
    local -a cmd=()
    case "$key" in
    go) cmd=("$TM" goverify "$trust" "127.0.0.1:$port" "$host") ;;
    openssl:*)
        cmd=("${key#openssl:}" s_client -connect "127.0.0.1:$port" -CAfile "$trust" -no-CApath -no-CAstore -verify_return_error)
        if is_ip "$host"; then cmd+=(-verify_ip "$host"); else cmd+=(-servername "$host" -verify_hostname "$host"); fi
        ;;
    curl) cmd=(curl -sS -o /dev/null --noproxy '*' --max-time 10 --cacert "$trust" --connect-to "$host:$port:127.0.0.1:$port" "https://$host:$port/") ;;
    java) cmd=("$JAVA" "$HERE/Verify.java" "$trust" "$port" "$host") ;;
    python-ssl) cmd=(python3 -I "$HERE/verify.py" ssl "$trust" "$port" "$host") ;;
    python-requests) cmd=(python3 -I "$HERE/verify.py" requests "$trust" "$port" "$host") ;;
    chromium | firefox)
        # the page must load for real: the generated chains' servers answer "ok" with HTTP 200
        # (the real server's page is whatever it serves, any status proves the TLS handshake)
        local body=()
        [ "$port" != "$REAL_PORT" ] && body=(ok)
        cmd=("${TMO[@]}" 300 node "$HERE/browser/verify-browser.mjs" "$key" "$trust" "$port" "$host" ${body[@]+"${body[@]}"})
        ;;
    macos)
        cmd=(security verify-cert)
        local c
        for c in "$chain"/c*.pem; do cmd+=(-c "$c"); done
        cmd+=(-r "$trust" -p ssl -s "$host")
        ;;
    esac
    local out rc=0 actual
    out="$("${cmd[@]}" </dev/null 2>&1)" || rc=$?
    case "$key" in
    chromium | firefox) # only the harness's own result line; Playwright prints notices of its own
        out="$(grep -E '^(accept|reject: |error: )' <<<"$out" | tail -n 1)" || true
        [ -n "$out" ] || out="error: the browser harness printed no result line" ;;
    esac
    if [ "$key" = python-requests ] && [ "$rc" -eq 3 ]; then
        return 3
    fi
    # A non-zero exit is a "reject" only when the output shows that certificate
    # verification itself failed. Anything else (connection refused, timeout, a server
    # that died, a wrong argument) is a harness error: "error", which becomes INVALID.
    if [ "$rc" -eq 0 ]; then actual=accept
    elif rejected_by_verification "$key" "$rc" "$out" "$id" "$expect"; then actual=reject
    else actual=error; fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$label" "$ver" "$id" "$scope" "$expect" "$actual" \
        "$(printf '%s ' "${cmd[@]}" | clean)" "$(printf '%s' "$out" | clean)" >>"$RAW"
}

run_verifier() { # <key> <label> <version> [cases file, default $CASES]
    local key="$1" label="$2" ver="$3" cases="${4:-$CASES}" id trust port host expect scope chain rc=0
    log "verifier: $label ($ver)"
    while IFS=$'\t' read -r id trust port host expect scope chain; do
        run_one "$key" "$label" "$ver" "$id" "$trust" "$port" "$host" "$expect" "$scope" "$chain" || rc=$?
        [ "$rc" -eq 3 ] && break
    done <"$cases"
    # the verifier's own control again after every case: a server that died or a
    # verifier that broke between rows makes the whole verifier INVALID (see section 5)
    if [ "$rc" -ne 3 ]; then
        local post
        post="$(awk -F'\t' '$1 == "A-control" {print; exit}' "$cases")"
        IFS=$'\t' read -r id trust port host expect scope chain <<<"$post"
        run_one "$key" "$label" "$ver" "A-control-post" "$trust" "$port" "$host" "$expect" "$scope" "$chain" || rc=$?
    fi
    return "$rc"
}

# Go
run_verifier go "Go (crypto/tls)" "$(go version | cut -d' ' -f3)"

# OpenSSL: every distinct binary, by version
OPENSSL_LIST="${OPENSSL_BINS:-}"
if [ -z "$OPENSSL_LIST" ]; then
    [ -x /opt/homebrew/opt/openssl@3/bin/openssl ] && OPENSSL_LIST="/opt/homebrew/opt/openssl@3/bin/openssl"
    if command -v openssl >/dev/null; then OPENSSL_LIST="$OPENSSL_LIST $(command -v openssl)"; fi
fi
seen=" "
for b in $OPENSSL_LIST; do
    v="$("$b" version | cut -d' ' -f1-2)"
    case "$seen" in *" $v "*) continue ;; esac
    seen="$seen$v "
    run_verifier "openssl:$b" "$v (s_client)" "$v" || true
done
[ -n "$OPENSSL_LIST" ] || not_run "OpenSSL 3" "-" "no openssl binary found"

# curl
if command -v curl >/dev/null; then
    cv="$(curl --version | head -n 1 | cut -d' ' -f1-2) ($(curl --version | head -n 1 | sed -E 's/^curl [^ ]+ \([^)]*\) //' | cut -c1-60))"
    run_verifier curl "curl" "$cv"
else
    not_run "curl" "-" "curl not found"
fi

# Java
JAVA=""
for cand in "${JAVA_BIN:-}" "$(command -v java 2>/dev/null || true)" /opt/homebrew/opt/openjdk/bin/java; do
    # the macOS /usr/bin/java stub exists but fails without a JDK, so try each one
    if [ -n "$cand" ] && [ -x "$cand" ] && "$cand" -version >/dev/null 2>&1; then JAVA="$cand"; break; fi
done
if [ -n "$JAVA" ]; then
    run_verifier java "Java (JSSE, HTTPS endpoint identification)" "$("$JAVA" -version 2>&1 | sed -n 's/.*version "\([^"]*\)".*/\1/p')"
else
    not_run "Java" "-" "no working java (set JAVA_BIN)"
fi

# Python
if command -v python3 >/dev/null; then
    pyv="$(python3 -I -c 'import ssl,sys; print(sys.version.split()[0], ssl.OPENSSL_VERSION)')"
    run_verifier python-ssl "Python ssl (stdlib; the backend of requests)" "$pyv"
    rv="$(python3 -I -c 'import requests; print(requests.__version__)' 2>/dev/null || true)"
    if [ -n "$rv" ]; then
        run_verifier python-requests "Python requests" "requests $rv, $pyv" || true
    else
        not_run "Python requests" "-" "the requests package is not installed here (pip install requests, then rerun)"
    fi
else
    not_run "Python" "-" "python3 not found"
fi

# Chromium and Firefox, driven by Playwright (scripts/tls-matrix/browser). One throwaway
# profile per case; the CA is imported into that profile's NSS database only. Chromium
# verifies with its own verifier (the exact build is in the version column); Firefox with
# its own mozilla::pkix. No ignore-certificate-errors flag, no system trust store, no
# /etc/hosts entry. Rows: every case above plus `A-control-noimport` (the right chain with
# NO CA imported must be refused for an unknown issuer: proves the harness can fail; the
# same page loads in `A-control`, where the CA is imported).
TOOLS="${TLS_MATRIX_TOOLS:-$REPO_ROOT/.scratch/tls-matrix-tools}"
export TLS_MATRIX_TOOLS="$TOOLS" TLS_MATRIX_PROFILES="$WORK/browser-profiles"
BCASES="$WORK/cases.browser.tsv"
{
    cat "$CASES"
    ctl_idx="$(awk -F'\t' '$1 == "A-control" {print $2}' "$CH/manifest.tsv")"
    printf 'A-control-noimport\t-\t%s\t%s\treject\tgate\t%s\n' "$((BASE_PORT + ctl_idx))" "$DNS_NAME" "$CH/A-control"
} >"$BCASES"
browser_why() {
    command -v node >/dev/null || { echo "node not found"; return; }
    [ -d "$TOOLS/pw/node_modules/playwright-core" ] || { echo "no browser toolchain in $TOOLS (run scripts/tls-matrix/browser/setup.sh)"; return; }
    ls -d "$TOOLS/browsers/$1"-* >/dev/null 2>&1 || { echo "no $1 build in $TOOLS/browsers (run scripts/tls-matrix/browser/setup.sh)"; return; }
    [ -x "$TOOLS/nss/root/usr/bin/certutil" ] || command -v certutil >/dev/null || { echo "certutil not found (libnss3-tools; setup.sh fetches it)"; return; }
}
for b in chromium firefox; do
    case "$b" in chromium) bl="Chromium (Playwright, own verifier)" ;; firefox) bl="Firefox (Playwright, own verifier)" ;; esac
    why="$(browser_why "$b")"
    if [ -n "$why" ]; then not_run "$bl" "-" "$why"; continue; fi
    if bv="$("${TMO[@]}" 300 node "$HERE/browser/verify-browser.mjs" "$b" --version 2>/dev/null)" && [ -n "$bv" ]; then
        run_verifier "$b" "$bl" "$bv, playwright-core $(node -p "require('$TOOLS/pw/node_modules/playwright-core/package.json').version"), headless, $(uname -sm)" "$BCASES" || true
    else
        not_run "$bl" "-" "the browser does not start with the toolchain in $TOOLS"
    fi
done

# macOS Security.framework (what Safari and curl-SecureTransport use)
if [ "$(uname -s)" = "Darwin" ] && [ "${TLS_MATRIX_MACOS:-}" = "1" ]; then
    run_verifier macos "macOS security verify-cert" "macOS $(sw_vers -productVersion)"
elif [ "$(uname -s)" = "Darwin" ]; then
    not_run "macOS security verify-cert" "macOS $(sw_vers -productVersion)" "not enabled: set TLS_MATRIX_MACOS=1 (read-only; the CA is given as an argument, no keychain is changed)"
else
    not_run "macOS security verify-cert" "-" "not a Mac"
fi

# Verifiers this script cannot drive
not_run "Safari" "-" "Safari's UI cannot be driven from a session"
not_run "Windows CryptoAPI" "-" "no Windows host available"

# ---- 5. results: PASS/FAIL; INVALID when the row was a harness error (actual "error"),
# when a verifier's own positive control failed (its rejects prove nothing) or when its
# control failed again after the case loop (the whole verifier is INVALID) --------------
RES="$WORK/results.tsv"
awk -F'\t' -v OFS='\t' '
NR == FNR {
    if ($3 ~ /^(real-dns|real-ip|A-control|B-control)$/ && $6 != "accept") bad[$1] = 1
    if ($3 == "A-control-post" && $6 != "accept") broke[$1] = 1
    next
}
{
    r = $6
    if ($6 == "NOT RUN") res = "NOT RUN"
    else if ($1 in broke) res = "INVALID"
    else if ($6 == "error") res = "INVALID"
    else if ($6 == $5) res = (($1 in bad) && $5 == "reject") ? "INVALID" : "PASS"
    else res = "FAIL"
    if ($6 == "NOT RUN") { actual = "-" } else { actual = $6 }
    print $1, $2, $3, $4, $5, actual, res, $7, $8
}' "$RAW" "$RAW" >"$RES.body"
{ printf 'verifier\tversion\tcase\tscope\texpected\tactual\tresult\tcommand\tdetail\n'; cat "$RES.body"; } >"$RES"
rm -f "$RES.body"

MD="$WORK/matrix.md"
{
    echo "| verifier | version | case | scope | expected | actual | result |"
    echo "|---|---|---|---|---|---|---|"
    tail -n +2 "$RES" | awk -F'\t' '{printf "| %s | %s | %s | %s | %s | %s | %s |\n", $1,$2,$3,$4,$5,$6,$7}'
} >"$MD"

gate_bad="$(awk -F'\t' 'NR>1 && $4=="gate" && ($7=="FAIL"||$7=="INVALID"){n++} END{print n+0}' "$RES")"
notrun="$(awk -F'\t' 'NR>1 && $7=="NOT RUN"{n++} END{print n+0}' "$RES")"
passn="$(awk -F'\t' 'NR>1 && $7=="PASS"{n++} END{print n+0}' "$RES")"
infob="$(awk -F'\t' 'NR>1 && $4=="info" && $7=="FAIL"{n++} END{print n+0}' "$RES")"
if [ "$gate_bad" -gt 0 ]; then verdict="MATRIX FAIL"; code=1
elif [ "$notrun" -gt 0 ]; then verdict="MATRIX INCOMPLETE"; code=3
else verdict="MATRIX PASS"; code=0; fi
{
    echo "$verdict"
    echo "rows: $passn PASS, $gate_bad gate FAIL/INVALID, $notrun NOT RUN; layout-B (root-only) rows that did not reject: $infob"
    echo "results: $RES"
} | tee "$WORK/verdict.txt" >&2
log "done: $verdict"
exit "$code"
