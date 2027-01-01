#!/bin/bash
# check-closures.sh — fails if any security closure claim lacks a proving test
# that actually runs and passes IN THE ENVIRONMENT ITS ROW CLAIMS.
#
# Caught missing: G01 was recorded in REMEDIATION-STATUS.md as "merged, fully
# addressed — 8 of 8 members" for three weeks. Five members had landed; the other
# three sat on an unmerged branch (112b64ff). An adversarial review later
# re-exploited the gap live, spending a full exploit build to learn what this
# check learns in one second.
#
# Three design rules, each from a failure:
#
#   1. Verify by test, not by commit. This repo squash-merges, so
#      `git merge-base --is-ancestor <branch> origin/main` returns false for
#      every correctly landed PR — a check that always fails is as useless as one
#      that always passes, and more corrosive, because it teaches people to
#      ignore it. The landed_commit column is informational only.
#
#   2. PASS is not "did not fail". `go test -run` over a name that matches
#      nothing EXITS ZERO, and a gated test with no DSN does not appear in output
#      at all, not even as SKIP — that is how 13 Postgres lock sites stayed
#      "verified" for months on the path where every one is a no-op. So this
#      requires a literal `--- PASS: <name>` line and reports SKIP, no-match and
#      unrecognised output as three distinct failures.
#
#   3. A race that can only be demonstrated against a real multi-connection
#      Postgres (not SQLite/mocks) genuinely CANNOT produce a `--- PASS` line
#      in every environment — #1646 and #1780 were left OUT of this ledger
#      entirely for exactly that reason: rule 2 makes any Postgres-gated test
#      SKIP here (this script's own invocations never set KEYORIX_TEST_PG_DSN),
#      which rule 2 then treats as a failure, so a row for either could not be
#      added without either breaking CI or weakening rule 2 for everyone. Two
#      real closures with no row, indistinguishable from closures that never
#      happened — the ledger's completeness became a function of which
#      environment it runs in, not of what was actually fixed. The
#      `verification` column (see docs/security-closures.d/HEADER.txt)
#      fixes this by making the row say which environment its proof requires,
#      so a skip can be judged against that claim instead of against a single
#      hardcoded assumption. This script still does not set the DSN itself —
#      .github/workflows/ci.yml's closures-pg job runs this SAME
#      script a second time, in a job that has a Postgres service — that
#      second run is what actually proves a pg-gated row; this rule just stops
#      the DSN-less run from reporting a false failure for it.
#
# Usage:
#   ./scripts/check-closures.sh              # verify every row in the ledger
#   ./scripts/check-closures.sh --self-test  # prove the check can go red (and
#                                             # that it can go green honestly)
set -euo pipefail
script_t0=$SECONDS

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/closure-pkg.sh
. "$REPO_ROOT/scripts/closure-pkg.sh"
# docs/security-closures.tsv is no longer committed: unless the caller supplies
# CLOSURE_LEDGER (--self-test and check-adr-conformance.sh do), build the flat
# ledger from docs/security-closures.d/ right now. The generator validates the
# fragments first and exits non-zero on a malformed one, which fails this check.
if [ -n "${CLOSURE_LEDGER:-}" ]; then
    LEDGER="$CLOSURE_LEDGER"
else
    LEDGER="$(mktemp)"
    trap 'rm -f "$LEDGER"' EXIT
    "$REPO_ROOT/scripts/gen-security-closures-tsv.sh" --stdout > "$LEDGER" || {
        echo "FAIL: could not build the closure ledger from docs/security-closures.d/" >&2; exit 1
    }
fi
fail=0
checked=0
gated_skips=0
die()  { echo "FAIL: $*" >&2; fail=1; }
note() { echo "  $*"; }

pg_available=false
if [ -n "${KEYORIX_TEST_PG_DSN:-}" ]; then
    pg_available=true
fi

if [ ! -f "$LEDGER" ]; then
    echo "FAIL: closure ledger not found at $LEDGER" >&2; exit 1
fi

rows=$(grep -vE '^[[:space:]]*(#|$)' "$LEDGER" || true)

# Fragment directory (dual-read, C-MERGE-FRICTION): when CLOSURE_LEDGER_D is
# set, every <dir>/*.tsv file is ONE more row in the same format, read in
# addition to the flat ledger above — so a new claim is a new file, not an
# append to a shared one (two PRs appending to one ledger is a guaranteed
# merge conflict). Unset (the default, i.e. the ledger generated from docs/security-closures.d/) means
# no fragments: that ledger is already generated from docs/security-closures.d/
# by scripts/gen-security-closures-tsv.sh, and reading that directory here as
# well would count every claim twice. A fragment must hold exactly one row;
# the duplicate-claim check below runs over legacy + fragment rows together.
LEDGER_D="${CLOSURE_LEDGER_D:-}"
if [ -n "$LEDGER_D" ] && [ -d "$LEDGER_D" ]; then
    for frag in "$LEDGER_D"/*.tsv; do
        [ -e "$frag" ] || continue
        if grep -q $'\r' "$frag"; then
            die "fragment $frag contains a carriage return (CRLF or CR inside a field) — a ledger fragment is one LF-terminated line"
            continue
        fi
        frag_rows=$(grep -vE '^[[:space:]]*(#|$)' "$frag" || true)
        n=$(grep -c . <<<"$frag_rows" || true)
        if [ "$n" -ne 1 ]; then
            die "fragment $frag holds $n rows — a ledger fragment must hold exactly one"
            continue
        fi
        if [ -z "$rows" ]; then rows="$frag_rows"; else rows="$rows"$'\n'"$frag_rows"; fi
    done
fi

if [ -z "$rows" ]; then
    echo "FAIL: closure ledger is empty — a ledger with no rows cannot fail, and" >&2
    echo "      a check that cannot fail is not a check." >&2
    exit 1
fi

dupes=$(cut -f1 <<<"$rows" | sort | uniq -d || true)
if [ -n "$dupes" ]; then
    die "duplicate claim_id in ledger:"; for d in $dupes; do note "$d"; done
fi

# Column order: claim_id  package  proving_test  verification  landed_commit  issue  note
while IFS=$'\t' read -r claim pkg test verification commit issue rest; do
    [ -z "${claim:-}" ] && continue
    case "${verification:-}" in
        default-ci|pg-gated)
            if [ -z "${pkg:-}" ] || [ -z "${test:-}" ]; then
                die "$claim: missing package or proving_test — a closure without a citation is not a closure"
            elif ! closure_pkg_resolve "$REPO_ROOT" "$pkg"; then
                die "$claim: $CLOSURE_PKG_ERR"
            fi
            ;;
        manual)
            if [ -z "${rest:-}" ]; then
                die "$claim: verification=manual requires a note citing the artefact a skeptical reader could go check"
            fi
            ;;
        *)
            die "$claim: verification column must be default-ci, pg-gated, or manual (got '${verification:-<empty>}')"
            ;;
    esac
    [ -z "${commit:-}" ] && die "$claim: missing landed_commit"
    [ -z "${issue:-}" ] && die "$claim: missing issue column (use '-' explicitly when there is no single corresponding GitHub issue)"
done <<<"$rows"
[ "$fail" -eq 0 ] || exit 1

# manual rows have no test to run — report them once, loudly, as unverified by
# CI (a claim, not evidence), then leave them out of the go-test loop below.
manual_claims=$(awk -F'\t' '$4=="manual" {print $1}' <<<"$rows")
if [ -n "$manual_claims" ]; then
    echo "==> manual (no automated test exists — verified by cited artefact only)"
    while IFS= read -r claim; do
        [ -z "$claim" ] && continue
        artefact=$(awk -F'\t' -v c="$claim" '$1==c {print $NF}' <<<"$rows")
        checked=$((checked + 1))
        note "UNVERIFIED-BY-CI $claim -> $artefact"
        note "   a self-reported artefact is a claim, not evidence — CI cannot check this row;"
        note "   it is accepted only because it says so honestly, not because it was proven"
    done <<<"$manual_claims"
fi

# Run `go test` for one package into its own files: <base>.out (combined output)
# and <base>.rc (exit code). Never fails the caller; the verdict is read later,
# in sorted package order, by closure_eval_pkg.
#
# A package in the cli module runs `go test` inside cli/ (its own go.mod); a
# root-module package runs from the repo root exactly as before. The cli
# module is not in go.work (the root go.work is `use .`), so it runs with
# GOWORK=off like every other cli-module job in ci.yml and the Makefile.
# Each call only reads its arguments, so several can run at once. Every package
# gets one `go test` process with its own working directory (the package dir),
# its own t.TempDir() tree and the shared, concurrency-safe Go build cache.
closure_run_pkg() {
    local mod_dir="$1" mod_pkg="$2" pattern="$3" base="$4" out rc
    set +e
    if [ "$mod_dir" = "." ]; then
        out=$(cd "$REPO_ROOT" && go test -count=1 -v -run "^(${pattern})\$" "$mod_pkg" 2>&1); rc=$?
    else
        out=$(cd "$REPO_ROOT/$mod_dir" && GOWORK=off go test -count=1 -v -run "^(${pattern})\$" "$mod_pkg" 2>&1); rc=$?
    fi
    set -e
    printf '%s\n' "$out" > "$base.out"
    # The .rc file is written last: its presence means the .out file is complete.
    printf '%s\n' "$rc" > "$base.rc"
}

# Verdict of one test's subtests, read from `go test -v` output on stdin: prints `ok` when the
# test has no subtests or at least one leaf subtest passed, `skip` when it has leaf subtests
# and every one skipped, `fail` when any leaf subtest failed. A leaf is a subtest line no other
# subtest line extends (`T/a` is not a leaf while `T/a/b` exists), so a middle level that
# reports PASS over skipped leaves does not count as a run.
closure_subtest_verdict() {
    awk -v t="$1" '
        match($0, /^[ \t]+--- (PASS|SKIP|FAIL): /) {
            st = $2; sub(/:$/, "", st); name = $3
            if (index(name, t "/") == 1) { status[name] = st; names[n++] = name }
        }
        END {
            for (i = 0; i < n; i++) {
                leaf = 1
                for (j = 0; j < n; j++) if (index(names[j], names[i] "/") == 1) { leaf = 0; break }
                if (!leaf) continue
                seen++
                if (status[names[i]] == "PASS") pass++
                else if (status[names[i]] == "FAIL") fail++
            }
            if (fail > 0) print "fail"
            else if (seen > 0 && pass == 0) print "skip"
            else print "ok"
        }'
}

# Evaluate one package from the files closure_run_pkg wrote. This is the former
# loop body, unchanged: same messages, same order, same verdicts.
closure_eval_pkg() {
    local pkg="$1" base="$2" out rc tests test claim verification sub
    tests=$(awk -F'\t' -v p="$pkg" '($4=="default-ci" || $4=="pg-gated") && $2==p {print $3}' <<<"$rows")
    out=$(<"$base.out")
    rc=$(<"$base.rc")
    if [ "$rc" -ne 0 ]; then
        die "$pkg: go test exited $rc"
        # Show the actual failures, not just the head of the log: the first 40
        # lines are usually a passing test's chatter, which hid every real
        # failure in this step (2026-09-23, #2016/#2021/#2022).
        { grep -nE -- '--- FAIL|^FAIL|panic:|_test\.go:[0-9]+: ' <<<"$out" | head -60
          echo "      ... last 40 lines:"; tail -n 40 <<<"$out"; } | sed 's/^/      /'
        # No `continue`: a package that exits non-zero still ran its tests, and
        # `go test -v` printed a verdict line for each one that got to run. Fall
        # through so every row of this package gets its own verdict below; the
        # one that failed is reported as failed, the others as ok. Skipping the
        # loop hid the `ok` line of every healthy row sharing the package
        # (seen on ./internal/storage/store).
    fi
    while IFS= read -r test; do
        [ -z "$test" ] && continue
        checked=$((checked + 1))
        # Several rows may cite the same proving test (a later row recording that another
        # issue is closed by the same fix). Join their claim ids, and take the STRICTEST
        # verification: pg-gated only when every sharing row is pg-gated, so one default-ci
        # row sharing a skipping test still fails.
        claim=$(awk -F'\t' -v p="$pkg" -v t="$test" '$2==p && $3==t {c = c (c == "" ? "" : ",") $1} END {print c}' <<<"$rows")
        verification=$(awk -F'\t' -v p="$pkg" -v t="$test" '$2==p && $3==t {if ($4 != "pg-gated") v = $4; else if (v == "") v = $4} END {print v}' <<<"$rows")
        # go test prints `--- PASS: <parent>` even when every subtest skipped, so a PASS line
        # is only evidence when at least one leaf subtest ran (or there are no subtests).
        sub=$(closure_subtest_verdict "$test" <<<"$out")
        if grep -qE "^--- PASS: ${test}([[:space:]]|$)" <<<"$out" && [ "$sub" = ok ]; then
            note "ok   $claim -> $test ($verification)"
        elif grep -qE "^--- FAIL: ${test}([[:space:]]|$)" <<<"$out" || [ "$sub" = fail ]; then
            die "$claim: proving test $test FAILED."
        elif grep -qE "^--- SKIP: ${test}([[:space:]]|$)" <<<"$out" || [ "$sub" = skip ]; then
            if [ "$sub" = skip ]; then
                note "every subtest of $test skipped: the parent's PASS line proves nothing"
            fi
            if [ "$verification" = "pg-gated" ] && [ "$pg_available" = false ]; then
                gated_skips=$((gated_skips + 1))
                note "gated-skip $claim -> $test (pg-gated, KEYORIX_TEST_PG_DSN not set in this"
                note "   invocation — expected, not evidence either way; a DIFFERENT CI job must"
                note "   run this script WITH the DSN for this claim to ever actually be proven)"
            else
                die "$claim: proving test $test SKIPPED, not passed."
                if [ "$verification" = "pg-gated" ]; then
                    note "     verification=pg-gated but KEYORIX_TEST_PG_DSN IS set in THIS"
                    note "     invocation, and the test skipped anyway — the gate condition this"
                    note "     row claims is met, so 'gated' is no longer an excuse: either the"
                    note "     test's own skip guard doesn't match what the row claims, or the"
                    note "     row is lying about being provable here."
                else
                    note "     A skipped test proves nothing. If it genuinely needs a DSN, mark"
                    note "     this row verification=pg-gated (and confirm a CI job actually runs"
                    note "     this script WITH that DSN, or the closure still has no evidence)."
                fi
            fi
        elif grep -q "no tests to run" <<<"$out"; then
            die "$claim: proving test $test DOES NOT EXIST (go test matched nothing, exited 0)."
            note "     The false-green case: a renamed, deleted or never-written test"
            note "     still reports success."
        elif [ "$rc" -ne 0 ]; then
            # The package run failed (see its failure lines above) and this test
            # never got a verdict: a build error, or a panic that killed the binary
            # before it ran. Say so per row instead of repeating the log.
            die "$claim: proving test $test has no verdict: $pkg's go test exited $rc before it ran."
        else
            die "$claim: proving test $test produced no PASS line and no recognised failure."
            sed -n '1,20p' <<<"$out" | sed 's/^/      /'
        fi
    done <<<"$tests"
}

# Worker pool size. CHECK_CLOSURES_JOBS=1 is the old strictly sequential run.
# With KEYORIX_TEST_PG_DSN set the packages' Postgres-backed tests would all
# share that one database (shared schema, cross-replica tests collide), so the
# run stays sequential unless CHECK_CLOSURES_PG_PARALLEL=1 says otherwise.
jobs_max="${CHECK_CLOSURES_JOBS:-4}"
case "$jobs_max" in
    ''|*[!0-9]*|0) echo "FAIL: CHECK_CLOSURES_JOBS must be a positive integer (got '$jobs_max')" >&2; exit 1 ;;
esac
if [ "$pg_available" = true ] && [ "${CHECK_CLOSURES_PG_PARALLEL:-0}" != 1 ] && [ "$jobs_max" -gt 1 ]; then
    echo "==> KEYORIX_TEST_PG_DSN is set: running packages one at a time (they share one database)"
    jobs_max=1
fi

closure_work=$(mktemp -d)
closure_pids=()
closure_cleanup() {
    local p
    for p in ${closure_pids[@]+"${closure_pids[@]}"}; do
        kill "$p" 2>/dev/null || true
    done
    rm -rf "$closure_work"
    if [ -z "${CLOSURE_LEDGER:-}" ]; then rm -f "$LEDGER"; fi
}
trap closure_cleanup EXIT

# Phase 1: resolve and build the pattern of every package, in sorted order.
# Plain indexed arrays (no `declare -A`): macOS /bin/bash is 3.2. Index i is the
# package's place in sorted order, which is also its evaluation order.
pk_name=(); pk_pattern=(); pk_moddir=(); pk_modpkg=(); pk_ok=()
i=0
# shellcheck disable=SC2013  # package paths are validated ./<dir>/<dir> words
for pkg in $(awk -F'\t' '$4=="default-ci" || $4=="pg-gated" {print $2}' <<<"$rows" | sort -u); do
    tests=$(awk -F'\t' -v p="$pkg" '($4=="default-ci" || $4=="pg-gated") && $2==p {print $3}' <<<"$rows")
    pk_name[i]="$pkg"
    pk_pattern[i]=$(paste -sd'|' - <<<"$tests")
    # Validated above, so this cannot fail; if it somehow does, fail closed
    # (reported in phase 2, in order).
    if closure_pkg_resolve "$REPO_ROOT" "$pkg"; then
        pk_ok[i]=1; pk_moddir[i]="$CLOSURE_MOD_DIR"; pk_modpkg[i]="$CLOSURE_MOD_PKG"
    else
        pk_ok[i]=0; pk_moddir[i]=""; pk_modpkg[i]=""
    fi
    i=$((i + 1))
done
npkgs=$i

# Start order only: the packages that took longest in CI go first so the pool
# does not end on one long tail. Evaluation (phase 2) stays in sorted order.
heavy_first=" ./server ./internal/core ./internal/config ./server/faultops ./server/http/handlers ./internal/auditverify "
start_order=()
for ((i = 0; i < npkgs; i++)); do
    case "$heavy_first" in *" ${pk_name[i]} "*) start_order+=("$i") ;; esac
done
for ((i = 0; i < npkgs; i++)); do
    case "$heavy_first" in *" ${pk_name[i]} "*) ;; *) start_order+=("$i") ;; esac
done

# Phase 1b: run them through the pool.
have_wait_n=false
if [ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -ge 3 ]; }; then
    have_wait_n=true
fi
[ "$jobs_max" -le 1 ] || echo "==> running $npkgs package(s), at most $jobs_max at a time"
running=0; oldest=0
for i in ${start_order[@]+"${start_order[@]}"}; do
    [ "${pk_ok[i]}" = 1 ] || continue
    if [ "$jobs_max" -le 1 ]; then
        closure_run_pkg "${pk_moddir[i]}" "${pk_modpkg[i]}" "${pk_pattern[i]}" "$closure_work/$i"
        continue
    fi
    if [ "$running" -ge "$jobs_max" ]; then
        if [ "$have_wait_n" = true ]; then
            wait -n || true
        else
            # No `wait -n`: wait for the oldest job instead.
            wait "${closure_pids[oldest]}" || true; oldest=$((oldest + 1))
        fi
        running=$((running - 1))
    fi
    closure_run_pkg "${pk_moddir[i]}" "${pk_modpkg[i]}" "${pk_pattern[i]}" "$closure_work/$i" &
    closure_pids+=("$!")
    running=$((running + 1))
done
wait

# Phase 2: evaluate in sorted package order, exactly as the old loop did.
for ((i = 0; i < npkgs; i++)); do
    pkg="${pk_name[i]}"
    echo "==> $pkg"
    if [ "${pk_ok[i]}" != 1 ]; then
        closure_pkg_resolve "$REPO_ROOT" "$pkg" || true
        die "$pkg: $CLOSURE_PKG_ERR"
        continue
    fi
    if [ ! -f "$closure_work/$i.rc" ]; then
        die "$pkg: go test produced no result (worker killed?)"
        continue
    fi
    closure_eval_pkg "$pkg" "$closure_work/$i"
done

if [ "${1:-}" = "--self-test" ]; then
    echo; echo "==> self-test: the check must reject every bad row below, and accept every good one"
    selffail=0

    # Calibration cases are independent sub-invocations of this script, so they
    # run through a bounded pool (same limit as the package pool, still one at a
    # time under a shared Postgres DSN). run_case only QUEUES a case; st_flush
    # waits for the running ones and prints every verdict in queue order, so the
    # output, messages and exit code are those of the old strictly sequential run.
    echo "timing: real ledger verified in $((SECONDS - script_t0))s" >&2
    st_t0=$SECONDS
    st_dir="$closure_work/selftest"; mkdir "$st_dir"
    st_n=0; st_done=0; st_running=0; st_oldest=0; st_pids=()
    case_jobs="$jobs_max"

    # Run one queued case's sub-invocation; its output and exit code go to files.
    st_case_run() {
        local base="$1" dsn="$2" out rc
        set +e
        if [ "$dsn" = "-" ]; then
            out=$(CLOSURE_LEDGER="$base.ledger" CLOSURE_LEDGER_D="$base.frags" "$0" 2>&1)
        elif [ -z "$dsn" ]; then
            out=$(CLOSURE_LEDGER="$base.ledger" CLOSURE_LEDGER_D="$base.frags" env -u KEYORIX_TEST_PG_DSN "$0" 2>&1)
        else
            out=$(CLOSURE_LEDGER="$base.ledger" CLOSURE_LEDGER_D="$base.frags" KEYORIX_TEST_PG_DSN="$dsn" "$0" 2>&1)
        fi
        rc=$?
        set -e
        printf '%s\n' "$out" > "$base.out"
        # Written last: its presence means the .out file is complete.
        printf '%s\n' "$rc" > "$base.rc"
    }

    # Start "$@" in the background when a pool slot is free (waiting for one
    # otherwise); with a limit of 1 run it right here.
    st_spawn() {
        if [ "$case_jobs" -le 1 ]; then "$@"; return 0; fi
        if [ "$st_running" -ge "$case_jobs" ]; then
            if [ "$have_wait_n" = true ]; then
                wait -n || true
            else
                wait "${st_pids[st_oldest]}" || true; st_oldest=$((st_oldest + 1))
            fi
            st_running=$((st_running - 1))
        fi
        "$@" &
        st_pids+=("$!")
        st_running=$((st_running + 1))
    }

    run_case() {
        # $1=description  $2=expected(reject|accept)  $3=row(s), one per line
        # $4=forced KEYORIX_TEST_PG_DSN for this sub-invocation ("" = unset, "-" = inherit ambient)
        # $5..=optional fragment files, each "name.tsv=<content>" — written into a
        #      fresh CLOSURE_LEDGER_D. Always a fresh dir, so the real fragment
        #      directory a wrapper (check-adr-conformance.sh) exported never leaks in.
        local desc="$1" expect="$2" body="$3" dsn="$4" base
        shift 4
        base="$st_dir/$st_n"; st_n=$((st_n + 1))
        mkdir "$base.frags"
        printf '%s\n' "$body" > "$base.ledger"
        local frag
        for frag in "$@"; do
            printf '%s\n' "${frag#*=}" > "$base.frags/${frag%%=*}"
        done
        printf '%s\n' "$desc" > "$base.desc"
        printf '%s\n' "$expect" > "$base.expect"
        # Optional: WANT_OUT="<line>\n<line>" (set on the call, e.g.
        # `WANT_OUT=... run_case ...`) names substrings the sub-invocation's
        # output MUST contain, one per line -- for cases whose point is WHAT is
        # reported, not only whether the run is rejected. Read now: it is a
        # per-call variable and the verdict is printed later.
        printf '%s\n' "${WANT_OUT:-}" > "$base.want"
        st_spawn st_case_run "$base" "$dsn"
    }

    # Wait for every queued case, then print the verdicts in queue order.
    st_flush() {
        local base desc expect out rc want
        wait
        st_running=0; st_oldest=0; st_pids=()
        while [ "$st_done" -lt "$st_n" ]; do
            base="$st_dir/$st_done"; st_done=$((st_done + 1))
            desc=$(<"$base.desc"); expect=$(<"$base.expect")
            if [ ! -f "$base.rc" ]; then
                echo "FAIL: self-test case '$desc' produced no result (worker killed?)" >&2
                selffail=1
                continue
            fi
            out=$(<"$base.out"); rc=$(<"$base.rc")
            while IFS= read -r want; do
                [ -z "$want" ] && continue
                if ! grep -qF -- "$want" <<<"$out"; then
                    echo "FAIL: self-test case '$desc' output lacks the required line: $want" >&2
                    sed -n '1,40p' <<<"$out" | sed 's/^/      /' >&2
                    selffail=1
                fi
            done < "$base.want"
            if [ "$expect" = "reject" ] && [ "$rc" -eq 0 ]; then
                echo "FAIL: self-test case '$desc' PASSED when it must be REJECTED — the checker" >&2
                echo "      cannot detect this bad row and is therefore worthless for it." >&2
                sed -n '1,40p' <<<"$out" | sed 's/^/      /' >&2
                selffail=1
            elif [ "$expect" = "accept" ] && [ "$rc" -ne 0 ]; then
                echo "FAIL: self-test case '$desc' was REJECTED when it must be ACCEPTED — the" >&2
                echo "      checker is too strict and will block an honest, correctly-gated row." >&2
                sed -n '1,40p' <<<"$out" | sed 's/^/      /' >&2
                selffail=1
            else
                echo "  ok: '$desc' correctly ${expect}ed (exit $rc)"
            fi
        done
    }

    run_case "nonexistent test" "reject" \
        'SELF-TEST-1	./internal/core	TestThisNameDoesNotExistAnywhere	default-ci	deadbeef	-	calibration row' \
        "-"

    run_case "default-ci row whose test skips" "reject" \
        'SELF-TEST-2	./internal/core	TestCheckClosuresSelfTestFixture_AlwaysSkip	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "pg-gated row, no DSN available, test skips" "accept" \
        'SELF-TEST-3	./internal/core	TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN	pg-gated	deadbeef	-	calibration row' \
        ""

    run_case "pg-gated row, DSN available, test skips anyway" "reject" \
        'SELF-TEST-4	./internal/core	TestCheckClosuresSelfTestFixture_AlwaysSkip	pg-gated	deadbeef	-	calibration row' \
        "host=localhost port=1 dbname=x user=x sslmode=disable password=x"

    run_case "two pg-gated rows sharing one skipping test, no DSN available" "accept" \
        'SELF-TEST-3A	./internal/core	TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN	pg-gated	deadbeef	-	calibration row
SELF-TEST-3B	./internal/core	TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN	pg-gated	deadbeef	-	calibration row (same test, other issue)' \
        ""

    run_case "pg-gated and default-ci rows sharing one skipping test" "reject" \
        'SELF-TEST-3C	./internal/core	TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN	pg-gated	deadbeef	-	calibration row
SELF-TEST-3D	./internal/core	TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN	default-ci	deadbeef	-	calibration row (default-ci must not hide behind the gated one)' \
        ""

    # A failing package must not suppress the per-row verdict of the healthy rows
    # that share it (seen on ./internal/storage/store). Red: one row's test fails,
    # the run is rejected, and the OTHER row still prints its own `ok` line while
    # the failed one is named. Green: both rows pass, both print `ok`.
    CHECK_CLOSURES_SELFTEST_FAIL=1 \
    WANT_OUT=$'ok   SELF-TEST-31 -> TestCheckClosuresSelfTestFixture_AlwaysPasses (default-ci)\nSELF-TEST-32: proving test TestCheckClosuresSelfTestFixture_FailsWhenAsked FAILED' \
    run_case "failing package: the healthy row in the same package still reports ok" "reject" \
        $'SELF-TEST-31\t./internal/core\tTestCheckClosuresSelfTestFixture_AlwaysPasses\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-32\t./internal/core\tTestCheckClosuresSelfTestFixture_FailsWhenAsked\tdefault-ci\tdeadbeef\t-\tcalibration row' \
        ""

    WANT_OUT=$'ok   SELF-TEST-33 -> TestCheckClosuresSelfTestFixture_AlwaysPasses (default-ci)\ngated-skip SELF-TEST-34 -> TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN (pg-gated, KEYORIX_TEST_PG_DSN not set in this\nok: 2 closure claim' \
    run_case "healthy package: every row reports its own verdict line" "accept" \
        $'SELF-TEST-33\t./internal/core\tTestCheckClosuresSelfTestFixture_AlwaysPasses\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-34\t./internal/core\tTestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN\tpg-gated\tdeadbeef\t-\tcalibration row' \
        ""

    # Subtest-aware verdicts (AUDIT-PURGE-ANCHOR-RACE-1): go test prints `--- PASS: <parent>`
    # even when every subtest skipped, so the top-level line alone cannot prove a row.
    WANT_OUT=$'gated-skip SELF-TEST-35 -> TestCheckClosuresSelfTestFixture_SubtestsAllSkip (pg-gated, KEYORIX_TEST_PG_DSN not set in this' \
    run_case "pg-gated row, no DSN available, every subtest skips: gate-skip, not ok" "accept" \
        'SELF-TEST-35	./internal/core	TestCheckClosuresSelfTestFixture_SubtestsAllSkip	pg-gated	deadbeef	-	calibration row' \
        ""

    run_case "default-ci row whose subtests all skip" "reject" \
        'SELF-TEST-36	./internal/core	TestCheckClosuresSelfTestFixture_SubtestsAllSkip	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "pg-gated row, DSN available, every subtest skips anyway" "reject" \
        'SELF-TEST-37	./internal/core	TestCheckClosuresSelfTestFixture_SubtestsAllSkip	pg-gated	deadbeef	-	calibration row' \
        "host=localhost port=1 dbname=x user=x sslmode=disable password=x"

    WANT_OUT=$'ok   SELF-TEST-38 -> TestCheckClosuresSelfTestFixture_SubtestsOneRuns (pg-gated)' \
    run_case "pg-gated row, one subtest ran and passed next to a skipped one: ok" "accept" \
        'SELF-TEST-38	./internal/core	TestCheckClosuresSelfTestFixture_SubtestsOneRuns	pg-gated	deadbeef	-	calibration row' \
        ""

    CHECK_CLOSURES_SELFTEST_FAIL=1 \
    WANT_OUT=$'SELF-TEST-39: proving test TestCheckClosuresSelfTestFixture_SubtestsSkipNextToFail FAILED' \
    run_case "a skipped subtest next to a failed one is rejected" "reject" \
        'SELF-TEST-39	./internal/core	TestCheckClosuresSelfTestFixture_SubtestsSkipNextToFail	pg-gated	deadbeef	-	calibration row' \
        ""

    run_case "invalid verification value" "reject" \
        'SELF-TEST-5	./internal/core	TestCheckClosuresSelfTestFixture_AlwaysSkip	sometimes	deadbeef	-	calibration row' \
        "-"

    run_case "manual row with no artefact note" "reject" \
        'SELF-TEST-6	-	-	manual	deadbeef	-	' \
        "-"

    run_case "manual row with an artefact note, no pkg/test needed" "accept" \
        'SELF-TEST-7	-	-	manual	deadbeef	-	calibration row citing a fake artefact' \
        "-"

    # Fragment-directory cases (CLOSURE_LEDGER_D). Manual rows only, so these
    # exercise the row-collection path without running go test.
    run_case "fragment row duplicating a legacy claim_id" "reject" \
        'SELF-TEST-8	-	-	manual	deadbeef	-	calibration row (legacy)' \
        "-" \
        'SELF-TEST-8.tsv=SELF-TEST-8	-	-	manual	deadbeef	-	calibration row (fragment)'

    run_case "two fragments with the same claim_id" "reject" \
        'SELF-TEST-9	-	-	manual	deadbeef	-	calibration row (legacy)' \
        "-" \
        'a.tsv=SELF-TEST-10	-	-	manual	deadbeef	-	calibration row' \
        'b.tsv=SELF-TEST-10	-	-	manual	deadbeef	-	calibration row'

    run_case "fragment holding two rows" "reject" \
        'SELF-TEST-11	-	-	manual	deadbeef	-	calibration row (legacy)' \
        "-" \
        $'SELF-TEST-12.tsv=SELF-TEST-12\t-\t-\tmanual\tdeadbeef\t-\tone\nSELF-TEST-13\t-\t-\tmanual\tdeadbeef\t-\ttwo'

    run_case "fragment row split across two lines (embedded newline in a field)" "reject" \
        'SELF-TEST-27	-	-	manual	deadbeef	-	calibration row (legacy)' \
        "-" \
        $'SELF-TEST-28.tsv=SELF-TEST-28\t-\t-\tmanual\tdeadbeef\t-\tnote with an\nembedded newline'

    run_case "fragment with CRLF line ending" "reject" \
        'SELF-TEST-29	-	-	manual	deadbeef	-	calibration row (legacy)' \
        "-" \
        $'SELF-TEST-30.tsv=SELF-TEST-30\t-\t-\tmanual\tdeadbeef\t-\tcalibration row\r'

    run_case "malformed fragment row (bad verification) is checked like a legacy row" "reject" \
        'SELF-TEST-14	-	-	manual	deadbeef	-	calibration row (legacy)' \
        "-" \
        'SELF-TEST-15.tsv=SELF-TEST-15	./internal/core	TestX	sometimes	deadbeef	-	calibration row'

    run_case "fragment-only ledger (legacy file holds comments only)" "accept" \
        '# header only' \
        "-" \
        'SELF-TEST-16.tsv=SELF-TEST-16	-	-	manual	deadbeef	-	calibration row citing a fake artefact'

    run_case "legacy + distinct fragment rows" "accept" \
        'SELF-TEST-17	-	-	manual	deadbeef	-	calibration row citing a fake artefact' \
        "-" \
        $'SELF-TEST-18.tsv=# a comment line is allowed\nSELF-TEST-18\t-\t-\tmanual\tdeadbeef\t-\tcalibration row citing a fake artefact'

    # cli-module cases: a ./cli/... row runs `go test` inside cli/ (own go.mod).
    run_case "cli-module row whose test passes" "accept" \
        'SELF-TEST-19	./cli/internal/securefiles	TestCheckClosuresSelfTestFixture_CLIModulePasses	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "cli-module row, package directory does not exist" "reject" \
        'SELF-TEST-20	./cli/internal/thispackagedoesnotexist	TestX	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "cli-module row, test does not exist" "reject" \
        'SELF-TEST-21	./cli/internal/securefiles	TestThisNameDoesNotExistAnywhere	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "cli-module row, bare path (no ./)" "reject" \
        'SELF-TEST-22	cli/internal/securefiles	TestCheckClosuresSelfTestFixture_CLIModulePasses	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "cli-module row, path relative to cli/ (no ./cli prefix) is a root-module path" "reject" \
        'SELF-TEST-23	./internal/securefiles	TestCheckClosuresSelfTestFixture_CLIModulePasses	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "cli-module row with a wildcard" "reject" \
        'SELF-TEST-24	./cli/...	TestCheckClosuresSelfTestFixture_CLIModulePasses	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "row with a parent-directory segment" "reject" \
        'SELF-TEST-25	./cli/../internal/core	TestCheckClosuresSelfTestFixture_SkipsWithoutPGDSN	pg-gated	deadbeef	-	calibration row' \
        ""

    run_case "row in a module the checker cannot run (operator/)" "reject" \
        'SELF-TEST-26	./operator/api	TestX	default-ci	deadbeef	-	calibration row' \
        ""

    # migrate-module cases: a ./migrate/... row runs `go test` inside migrate/ (own go.mod).
    run_case "migrate-module row whose test passes" "accept" \
        'SELF-TEST-27	./migrate/internal/accessplan	TestCheckClosuresSelfTestFixture_MigrateModulePasses	default-ci	deadbeef	-	calibration row' \
        ""

    run_case "migrate-module row, test does not exist" "reject" \
        'SELF-TEST-28	./migrate/internal/accessplan	TestThisNameDoesNotExistAnywhere	default-ci	deadbeef	-	calibration row' \
        ""

    # Worker-pool cases (CHECK_CLOSURES_JOBS). Three packages (root, cli and
    # migrate modules) so the pool really has several to run at once.
    multi_ok=$'SELF-TEST-41\t./internal/core\tTestCheckClosuresSelfTestFixture_AlwaysPasses\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-42\t./cli/internal/securefiles\tTestCheckClosuresSelfTestFixture_CLIModulePasses\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-43\t./migrate/internal/accessplan\tTestCheckClosuresSelfTestFixture_MigrateModulePasses\tdefault-ci\tdeadbeef\t-\tcalibration row'
    multi_missing=$'SELF-TEST-44\t./cli/internal/securefiles\tTestThisNameDoesNotExistAnywhere\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-45\t./internal/core\tTestCheckClosuresSelfTestFixture_AlwaysPasses\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-46\t./migrate/internal/accessplan\tTestCheckClosuresSelfTestFixture_MigrateModulePasses\tdefault-ci\tdeadbeef\t-\tcalibration row'
    multi_fail=$'SELF-TEST-47\t./cli/internal/securefiles\tTestCheckClosuresSelfTestFixture_CLIModulePasses\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-48\t./internal/core\tTestCheckClosuresSelfTestFixture_FailsWhenAsked\tdefault-ci\tdeadbeef\t-\tcalibration row\nSELF-TEST-49\t./migrate/internal/accessplan\tTestCheckClosuresSelfTestFixture_MigrateModulePasses\tdefault-ci\tdeadbeef\t-\tcalibration row'

    CHECK_CLOSURES_JOBS=4 \
    run_case "pool of 4: several packages, all passing" "accept" "$multi_ok" ""

    CHECK_CLOSURES_JOBS=4 \
    WANT_OUT=$'ok   SELF-TEST-45 -> TestCheckClosuresSelfTestFixture_AlwaysPasses (default-ci)\nSELF-TEST-44: proving test TestThisNameDoesNotExistAnywhere DOES NOT EXIST (go test matched nothing, exited 0).\nok   SELF-TEST-46 -> TestCheckClosuresSelfTestFixture_MigrateModulePasses (default-ci)' \
    run_case "pool of 4: a missing test in one of several packages is still rejected, same message" "reject" "$multi_missing" ""

    CHECK_CLOSURES_JOBS=4 CHECK_CLOSURES_SELFTEST_FAIL=1 \
    WANT_OUT=$'SELF-TEST-48: proving test TestCheckClosuresSelfTestFixture_FailsWhenAsked FAILED\nok   SELF-TEST-47 -> TestCheckClosuresSelfTestFixture_CLIModulePasses (default-ci)\nok   SELF-TEST-49 -> TestCheckClosuresSelfTestFixture_MigrateModulePasses (default-ci)' \
    run_case "pool of 4: a failing package among passing ones is rejected" "reject" "$multi_fail" ""

    # Queued cases keep their own WANT_OUT and their own verdict: two cases
    # queued back to back, each with a different required line, both running at
    # once, must each be checked against ITS output (a late read of WANT_OUT, or
    # a mix-up of the per-case result files, turns one of them red).
    WANT_OUT=$'UNVERIFIED-BY-CI SELF-TEST-50 -> queued case one' \
    run_case "queued case keeps its own required line (one)" "accept" \
        $'SELF-TEST-50\t-\t-\tmanual\tdeadbeef\t-\tqueued case one' \
        "-"
    WANT_OUT=$'UNVERIFIED-BY-CI SELF-TEST-51 -> queued case two' \
    run_case "queued case keeps its own required line (two)" "accept" \
        $'SELF-TEST-51\t-\t-\tmanual\tdeadbeef\t-\tqueued case two' \
        "-"
    WANT_OUT=$'SELF-TEST-52: verification=manual requires a note' \
    run_case "queued case keeps its own verdict (rejected next to accepted ones)" "reject" \
        $'SELF-TEST-52\t-\t-\tmanual\tdeadbeef\t-\t' \
        "-"

    # Same ledger, pool of 1 and pool of 4: identical output (same order, same
    # messages, same exit code). Only deterministic outputs are compared: the
    # passing and the missing-test ledgers print no go test timings.
    st_pool_run() {
        local base="$1" jobs="$2" out rc
        set +e
        out=$(CLOSURE_LEDGER="$st_dir/cmp.$3.ledger" CLOSURE_LEDGER_D="$st_dir/cmp.empty" CHECK_CLOSURES_JOBS="$jobs" env -u KEYORIX_TEST_PG_DSN "$0" 2>&1); rc=$?
        set -e
        printf '%s\n' "$out" > "$base.out"
        printf '%s\n' "$rc" > "$base.rc"
    }
    mkdir "$st_dir/cmp.empty"
    for ledger_name in multi_ok multi_missing; do
        printf '%s\n' "${!ledger_name}" > "$st_dir/cmp.$ledger_name.ledger"
        st_spawn st_pool_run "$st_dir/cmp.$ledger_name.1" 1 "$ledger_name"
        st_spawn st_pool_run "$st_dir/cmp.$ledger_name.4" 4 "$ledger_name"
    done
    # Print the queued cases first (their lines come before the comparison's).
    st_flush
    echo "timing: calibration cases and pool comparison runs took $((SECONDS - st_t0))s" >&2
    for ledger_name in multi_ok multi_missing; do
        b1="$st_dir/cmp.$ledger_name.1"; b4="$st_dir/cmp.$ledger_name.4"
        if [ ! -f "$b1.rc" ] || [ ! -f "$b4.rc" ]; then
            echo "FAIL: self-test case 'pool of 1 vs pool of 4 ($ledger_name)': no result (worker killed?)" >&2
            selffail=1
            continue
        fi
        pool1=$(<"$b1.out"); pool1_rc=$(<"$b1.rc")
        pool4=$(<"$b4.out"); pool4_rc=$(<"$b4.rc")
        # Drop the pool banner (it only exists for jobs > 1); everything else must match.
        pool4=$(grep -vF '==> running ' <<<"$pool4" || true)
        if [ "$pool1_rc" -ne "$pool4_rc" ] || [ "$pool1" != "$pool4" ]; then
            echo "FAIL: self-test case 'pool of 1 vs pool of 4 ($ledger_name)': output or exit code differs" >&2
            diff <(printf '%s\n' "$pool1") <(printf '%s\n' "$pool4") | sed 's/^/      /' >&2 || true
            selffail=1
        else
            echo "  ok: 'pool of 1 vs pool of 4 ($ledger_name)' identical output and exit code (exit $pool1_rc)"
        fi
    done

    CHECK_CLOSURES_JOBS=abc \
    run_case "worker limit that is not a number" "reject" "$multi_ok" ""
    CHECK_CLOSURES_JOBS=0 \
    run_case "worker limit 0" "reject" "$multi_ok" ""

    st_flush

    # The fragment-shape validator lives in the generator; run its own self-test.
    st_t0=$SECONDS
    echo; "$REPO_ROOT/scripts/gen-security-closures-tsv.sh" --self-test || selffail=1
    echo "timing: generator self-test took $((SECONDS - st_t0))s; total $((SECONDS - script_t0))s" >&2

    if [ "$selffail" -ne 0 ]; then
        exit 1
    fi
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "ok: $checked closure claim(s) verified ($gated_skips gate-skipped in this invocation — see above)"
else
    echo "CLOSURE VERIFICATION FAILED — do not treat the ledger as accurate" >&2; exit 1
fi
