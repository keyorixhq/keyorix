#!/usr/bin/env bash
# lib-nuclei.sh -- helpers for scan-nuclei.sh, sourced. Everything here reads
# files and prints; nothing talks to docker or the target, so the tests in
# scripts/dast/nuclei/tests/ can drive each piece with fixtures.
#
# shellcheck shell=bash

NUCLEI_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# nuclei_duration_secs DURATION: "45m", "2h", "90s" or plain seconds -> seconds.
# Returns 1 on anything else, so a typo in NUCLEI_PASS_TIMEOUT fails the run
# instead of becoming "no limit".
nuclei_duration_secs() {
    local d="$1"
    case "$d" in
        *[!0-9smh]* | "" | [smh]*) return 1 ;;
        *h) echo $((${d%h} * 3600)) ;;
        *m) echo $((${d%m} * 60)) ;;
        *s) echo $((${d%s})) ;;
        *[!0-9]*) return 1 ;;
        *) echo $((d)) ;;
    esac
}

# nuclei_ops SPEC: "METHOD PATH public|bearer QUERY" per operation of the
# OpenAPI file (see openapi-ops.awk).
nuclei_ops() {
    awk -f "$NUCLEI_LIB_DIR/openapi-ops.awk" "$1"
}

# nuclei_public_targets OPS BASE: one URL per public path, from the spec's own
# security declarations (never a hand list). Path parameters get a fixed
# placeholder: the public routes take tokens, not ids, and a template only
# needs a path that reaches the handler.
nuclei_public_targets() {
    local ops="$1" base="$2"
    awk -v base="$base" '$3 == "public" { p = $2; gsub(/\{[^}]*\}/, "dast", p); print base p }' "$ops" | sort -u
}

# nuclei_bearer_get_ops OPS: "PATH QUERY" for every bearer GET operation outside
# /auth/ and /system/. Pass B scans GET only: a GET does not create, change or
# delete anything, and the -dast fuzzers rewrite query values, never the
# method. /auth/ and /system/ are left out so the scan cannot log its own
# session out or touch bootstrap.
nuclei_bearer_get_ops() {
    awk '$1 == "GET" && $3 == "bearer" && $2 !~ /^\/(auth|system)\// { print $2, $4 }' "$1"
}

# nuclei_query_string QUERY: "a,b" -> "?a=1&b=1"; "-" -> "". The -dast fuzzers
# only mutate parameters that exist on the URL, so every declared query
# parameter is put there with a harmless value.
nuclei_query_string() {
    local q="$1" out="" n rest
    [ "$q" = "-" ] && return 0
    rest="$q"
    while [ -n "$rest" ]; do
        n="${rest%%,*}"
        if [ "$n" = "$rest" ]; then rest=""; else rest="${rest#*,}"; fi
        out="${out:+$out&}$n=1"
    done
    printf '?%s' "$out"
}

# nuclei_join SEP ITEM...: the ITEMs joined by the string SEP, no trailing SEP.
nuclei_join() {
    local sep="$1" out="" first=1 item
    shift
    for item in "$@"; do
        if [ "$first" = 1 ]; then out="$item"; first=0; else out="$out$sep$item"; fi
    done
    printf '%s' "$out"
}

# nuclei_fill_path PATH RESOLVER: replace each {param} with a real id. RESOLVER
# is a command called as `RESOLVER COLLECTION`, COLLECTION being the path up to
# the parameter with earlier parameters already filled (/api/v1/projects/7/secrets
# for the second parameter of /api/v1/projects/{id}/secrets/{secretId}); it prints
# an id or nothing. Prints the filled path, or nothing (exit 1) when any
# parameter has no id, so the op is skipped and counted, never sent with an id
# that cannot exist.
nuclei_fill_path() {
    local path="$1" resolver="$2" done="" rest seg id
    rest="${path#/}"
    while [ -n "$rest" ]; do
        seg="${rest%%/*}"
        if [ "$seg" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
        case "$seg" in
            \{*\})
                id="$("$resolver" "$done")" || id=""
                [ -n "$id" ] || return 1
                done="$done/$id"
                ;;
            *) done="$done/$seg" ;;
        esac
    done
    printf '%s\n' "$done"
}

# nuclei_first_id: the first "id" in a list response on stdin (the envelope is
# {data: [...]} or {data: {items: [...]}} depending on the handler).
nuclei_first_id() {
    jq -r 'first(.data | .. | objects | select(has("id")) | .id | tostring) // empty' 2>/dev/null
}

# nuclei_stats_last FILE: the last `-sj` stats line nuclei printed.
nuclei_stats_last() {
    # A run that died before its first stats line has none: print nothing
    # (the caller fails the run on that), never fail the pipeline.
    { grep -E '^\{"duration":' "$1" 2>/dev/null || :; } | tail -1
}

# nuclei_stat LINE FIELD: one field of a stats line, 0 when absent.
nuclei_stat() {
    jq -r --arg f "$2" '.[$f] // "0"' <<<"${1:-{\}}" 2>/dev/null || echo 0
}

# nuclei_filter_output TARGET_HOST COUNTS_FILE: stdin is nuclei's combined
# output with -debug-resp. Counts the status line of every dumped response from
# TARGET_HOST into COUNTS_FILE ("total=N s2xx=N s401=N s403=N other=N") and
# passes only nuclei's own log and stats lines through. Response headers and
# bodies are never echoed: a body may hold secret material, and nothing here
# keeps it. (-debug-req is never used: it would dump the Authorization header.)
nuclei_filter_output() {
    awk -v target="$1" -v out="$2" '
    BEGIN { total = s2 = s401 = s403 = other = 0; cur = "" }
    /^\[DBG\] \[[^]]*\] Dumped HTTP response / {
        u = $0; sub(/^.*Dumped HTTP response /, "", u)
        sub(/^[a-z]+:\/\//, "", u); sub(/\/.*$/, "", u)
        cur = u; next
    }
    /^HTTP\/[0-9.]+ [0-9][0-9][0-9]/ {
        if (cur == target) {
            code = $2; total++
            if (code ~ /^2/) s2++; else if (code == "401") s401++; else if (code == "403") s403++; else other++
        }
        cur = ""; next
    }
    /^\[(INF|WRN|ERR|FTL)\] / || /^\{"duration":/ { print; fflush(); next }
    END { printf "total=%d s2xx=%d s401=%d s403=%d other=%d\n", total, s2, s401, s403, other > out }
    '
}

# nuclei_count COUNTS_FILE KEY: one number out of a nuclei_filter_output file.
nuclei_count() {
    awk -v k="$2" '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == k) { print kv[2]; exit } } }' "$1" 2>/dev/null
}

# Results are told apart by URL prefix (matched-at), not by nuclei's `host`
# field, which carries the host without the port.

# nuclei_control_found JSONL CONTROL_URL TEMPLATE_ID: did the run report the
# planted weakness?
nuclei_control_found() {
    [ -s "$1" ] || return 1
    jq -e -s --arg u "$2/" --arg t "$3" \
        'any(.[]; ((."matched-at" // "") + "/" | startswith($u)) and ."template-id" == $t)' "$1" >/dev/null 2>&1
}

# nuclei_strip_extracted FILE...: drop `extracted-results` from nuclei JSONL
# files, in place. -or hides nothing there: the field holds the value a
# template's extractor took out of the response, which in pass B is the viewer's
# own response, so a secret-pattern template leaves the secret in the file. A
# file that cannot be rewritten (unreadable, not JSON) is deleted instead.
nuclei_strip_extracted() {
    local f
    for f in "$@"; do
        [ -e "$f" ] || continue
        if jq -c 'del(."extracted-results")' "$f" >"$f.strip" 2>/dev/null && mv -f "$f.strip" "$f"; then
            continue
        fi
        rm -f "$f" "$f.strip"
    done
}

# nuclei_split_control CONTROL_URL OUT_CONTROL JSONL...: results against the
# control go to OUT_CONTROL (and nowhere else); the rest to stdout. Pass B files
# (run-b-*) lose their extracted-results first, in place and so also in the
# OUT_CONTROL and stdout copies.
nuclei_split_control() {
    local url="$1/" out="$2"
    shift 2
    : >"$out"
    local f
    for f in "$@"; do
        case "${f##*/}" in run-b-*) nuclei_strip_extracted "$f" ;; esac
        [ -s "$f" ] || continue
        jq -c --arg u "$url" 'select((."matched-at" // "") + "/" | startswith($u))' "$f" >>"$out"
        jq -c --arg u "$url" 'select((."matched-at" // "") + "/" | startswith($u) | not)' "$f"
    done
}

# nuclei_jsonl_to_sarif: nuclei JSONL results on stdin -> one SARIF 2.1.0 run on
# stdout, the shape create-issues.sh and the intake read (.runs[0].results[],
# ruleId, level, message.text, locations[0]...uri). nuclei's own -sarif-export
# records only the host (uri "."), which can neither tell the control apart nor
# give an issue its URL. Levels follow create-issues.sh, which files `warning` as
# Medium and `error` as High: info none, low note, medium warning, high and
# critical error. nuclei's own export writes medium as `note`, so a medium finding
# never became an issue.
nuclei_jsonl_to_sarif() {
    jq -s '
    def level: {"info":"none","low":"note","medium":"warning","high":"error","critical":"error"}[.info.severity // "info"] // "none";
    {
      "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      "version": "2.1.0",
      "runs": [{
        "tool": {"driver": {"name": "Nuclei", "informationUri": "https://github.com/projectdiscovery/nuclei",
          "rules": (map({id: ."template-id", name: (.info.name // ."template-id"),
                         properties: {severity: (.info.severity // "info"), tags: (.info.tags // [])}})
                    | unique_by(.id))}},
        "invocations": [{"executionSuccessful": true}],
        "results": map({
          ruleId: ."template-id",
          level: level,
          message: {text: "\(.info.name // ."template-id") (\(."template-id")) found on \(."matched-at" // .host)"},
          locations: [{physicalLocation: {artifactLocation: {uri: (."matched-at" // .host)}}}]
        })
      }]
    }'
}
