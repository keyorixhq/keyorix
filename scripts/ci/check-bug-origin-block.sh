#!/usr/bin/env bash
# Checks that a PR titled fix(...)/fix: ... has filled in the "Bug origin"
# block from .github/PULL_REQUEST_TEMPLATE.md / COMMON-RULES.md's "Definition
# of done and bug-origin tracking": Introduced-by, Detected-by, Class,
# Severity. Reads PR_TITLE/PR_BODY from the environment (set by the calling
# workflow step from github.event.pull_request.title/.body) rather than
# argv/a script-text template, so untrusted PR content is never interpreted
# as shell syntax -- only ever read as data by bash's own regex/parameter
# expansion (never eval'd, never passed to a command whose output is reused
# as code).
#
# WARN-ONLY by default: prints what's missing but exits 0, so no PR is blocked.
# It was meant to turn required after the week 2026-10-03 -- 2026-10-10; it did
# not. The flip is now an env switch, no code change: BUG_ORIGIN_ENFORCE=1 makes
# a missing or unfilled field exit 1 (set it in the CI step's env: when the
# numbers in the rollout report allow it).
#
# A field line is accepted in the template form (`Introduced-by: x`) and in the
# markdown forms real PR bodies use: `- Introduced-by: x`, `* Introduced-by: x`,
# `- **Introduced-by:** x`, `**Introduced-by**: x`. Measured over the 36 merged
# fix(...) PRs of 2026-12-02..06: 3 of them used a bullet or bold form that the
# template-only parser rejected although all four fields were filled in.
#
# `Guard:` is required by COMMON-RULES but is NOT checked here (it is not in
# REQUIRED_FIELDS), and so is whether a value is true; only presence is.
#
#   PR_TITLE=... PR_BODY=... scripts/ci/check-bug-origin-block.sh
#   scripts/ci/check-bug-origin-block.sh --replay FILE   # lines "<pr>\t<field lines joined by ' ¦ '>"
#
# Parses PR_BODY with bash's own regex matching (no grep -P / sed dialect
# dependency -- GNU and BSD grep disagree on -P support, and this script
# must behave identically on ubuntu-latest CI and a contributor's Mac).
set -euo pipefail

REQUIRED_FIELDS=(Introduced-by Detected-by Class Severity)

# missing_fields BODY: prints the names of the required fields that are absent or
# unfilled, space separated (empty output = all filled in).
missing_fields() {
    local body="$1" line field value
    local -A field_value=()
    local -a missing=()
    while IFS= read -r line; do
        for field in "${REQUIRED_FIELDS[@]}"; do
            if [[ -z "${field_value[$field]+x}" ]]; then
                local re="^[[:space:]>*-]*\*{0,2}${field}\*{0,2}:\*{0,2}[[:space:]]*(.*)$"
                if [[ "$line" =~ $re ]]; then
                    field_value[$field]="${BASH_REMATCH[1]}"
                fi
            fi
        done
    done <<<"$body"
    for field in "${REQUIRED_FIELDS[@]}"; do
        value="${field_value[$field]:-}"
        # Trim surrounding whitespace (read -r doesn't; the regex's [[:space:]]*
        # only trims leading).
        value="${value%"${value##*[![:space:]]}"}"
        if [[ -z "$value" ]] || [[ "$value" == *'<!--'* ]] || [[ "${value,,}" == "todo" ]]; then
            missing+=("$field")
        fi
    done
    echo "${missing[*]:-}"
}

replay() { # file: "<pr>\t<field lines joined by ' ¦ '>"; same parser as a live run
    local f="$1" pr rest body total=0 bad=0 absent=0 m
    local -A per_field=()
    [ -r "$f" ] || { echo "replay: cannot read $f" >&2; return 1; }
    while IFS=$'\t' read -r pr rest; do
        [ -n "$pr" ] || continue
        total=$((total + 1))
        body="${rest// ¦ /$'\n'}"
        m="$(missing_fields "$body")"
        if [ -z "$m" ]; then
            echo "PR #$pr: ok"
            continue
        fi
        bad=$((bad + 1))
        [ -n "$rest" ] || absent=$((absent + 1))
        echo "PR #$pr: missing $m$([ -n "$rest" ] || echo ' (no Bug origin lines at all)')"
        for field in $m; do per_field[$field]=$(( ${per_field[$field]:-0} + 1 )); done
    done <"$f"
    echo "replay: $total fix PR(s), $bad would warn ($absent with no block at all); missing per field: $(for k in "${REQUIRED_FIELDS[@]}"; do printf '%s=%s ' "$k" "${per_field[$k]:-0}"; done)"
}

self_test() {
    local self fail=0 out rc
    self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
    local plain=$'Introduced-by: abc123\nDetected-by: review\nClass: other\nSeverity: low'
    local bullet=$'- Introduced-by: abc123\n- Detected-by: review\n- Class: other\n- Severity: low'
    local bold=$'- **Introduced-by:** abc123\n- **Detected-by:** review\n**Class**: other\n**Severity:** low'
    local template=$'Introduced-by: <!-- commit -->\nDetected-by: todo\nClass: other\nSeverity: low'
    run() { # title body [env...]
        local t="$1" b="$2"
        shift 2
        rc=0
        out="$(env "$@" PR_TITLE="$t" PR_BODY="$b" "$self" 2>&1)" || rc=$?
    }
    local b
    for b in "$plain" "$bullet" "$bold"; do
        run "fix(x): y" "$b" BUG_ORIGIN_ENFORCE=1
        { [ "$rc" = 0 ] && grep -q '^OK:' <<<"$out"; } || { echo "SELF-TEST FAIL: a filled block must pass (rc=$rc): $out" >&2; fail=1; }
    done
    run "fix(x): y" "$template"
    { [ "$rc" = 0 ] && grep -q 'unfilled for: Introduced-by Detected-by' <<<"$out"; } || { echo "SELF-TEST FAIL: unfilled template must warn naming both fields (rc=$rc): $out" >&2; fail=1; }
    run "fix(x): y" "$template" BUG_ORIGIN_ENFORCE=1
    { [ "$rc" = 1 ] && grep -q '^::error::' <<<"$out"; } || { echo "SELF-TEST FAIL: enforced unfilled template must exit 1 (rc=$rc): $out" >&2; fail=1; }
    run "feat(x): y" "" BUG_ORIGIN_ENFORCE=1
    { [ "$rc" = 0 ] && grep -q '^Not a fix' <<<"$out"; } || { echo "SELF-TEST FAIL: a non-fix PR needs no block (rc=$rc): $out" >&2; fail=1; }
    [ "$fail" = 0 ] && echo "check-bug-origin-block self-test OK: plain, bullet and bold forms pass; an unfilled block warns (exit 0) and fails with BUG_ORIGIN_ENFORCE=1; a non-fix title is skipped"
    return "$fail"
}

# is_fix_title TITLE: the one definition of "this is a fix PR" (also used by check-ledger-row.sh).
is_fix_title() { [[ "$1" =~ ^fix(\(.+\))?: ]]; }

case "${1:-}" in
    --is-fix) is_fix_title "${PR_TITLE:-}"; exit $? ;; # exit 0 = fix PR, 1 = not
    --self-test) self_test; exit $? ;;
    --replay) replay "${2:?replay FILE}"; exit $? ;;
esac

: "${PR_TITLE:?PR_TITLE must be set}"
: "${PR_BODY:=}"

if ! is_fix_title "$PR_TITLE"; then
    echo "Not a fix(...)/fix: PR (title: \"$PR_TITLE\") -- Bug origin block not required."
    exit 0
fi

missing_list="$(missing_fields "$PR_BODY")"

if [[ -z "$missing_list" ]]; then
    echo "OK: Bug origin block is filled in."
    exit 0
fi

if [[ "${BUG_ORIGIN_ENFORCE:-0}" == 1 ]]; then
    echo "::error::This fix(...) PR's Bug origin block is missing or unfilled for: ${missing_list}. See .github/PULL_REQUEST_TEMPLATE.md and COMMON-RULES.md's \"Definition of done and bug-origin tracking\"."
    exit 1
fi

echo "::warning::This fix(...) PR's Bug origin block is missing or unfilled for: ${missing_list}. See .github/PULL_REQUEST_TEMPLATE.md and COMMON-RULES.md's \"Definition of done and bug-origin tracking\". Warn-only for now -- set BUG_ORIGIN_ENFORCE=1 in the CI step to make it required."
exit 0
