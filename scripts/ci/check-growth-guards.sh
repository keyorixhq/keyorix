#!/usr/bin/env bash
# Architecture-growth guard: fails when a package of the root module under
# internal/ or server/ outgrows its own ceiling in scripts/ci/growth-ceilings.tsv.
#
#   (a) files-per-package: non-test .go files in one package
#   (b) dependents-per-package: packages of the module that transitively import it
#
# Why: every package that keeps growing makes each later change touch more
# files, collide with more PRs, rebuild more of the tree and cost more CI and
# review. Nobody pays that bill at design time, so the build does. Baseline,
# method and the reasons for the numbers: docs/design/architecture-growth-baseline.md.
#
# Per-package ratchet (decided 2026-12-27, CORE-ARCH-B2-1). Two global ceilings were
# raised twice in two months (2026-10-27, 2026-12-11 #5300) and were over again after
# 16 days, and a global ceiling only constrains the one package that sets it. Now every
# package has a row (its measured value plus small headroom) in growth-ceilings.tsv, a
# package without a row gets the *default row, and a ceiling only goes down unless the
# row's reason column is replaced with why (--ratchet checks that against a base ref).
# Files, not LOC, because LOC counts generated code (server/proto/pb is 2 files and
# 17k lines, internal/faultstorage 3 files and 8k lines) while a file count does
# not move when a generator runs; the file count does rise when people add yet
# another file to a package that is already the dumping ground.
#
# When growth is intended: edit that package's row in growth-ceilings.tsv, in the PR
# that causes it, and replace the reason. Do not raise it silently. Better: split the package.
#
#   scripts/ci/check-growth-guards.sh              # check against the ceilings
#   scripts/ci/check-growth-guards.sh --ratchet [REF]  # also: a raised ceiling needs a new reason (REF default origin/main)
#   scripts/ci/check-growth-guards.sh --print      # the measurement, worst first
#   scripts/ci/check-growth-guards.sh --self-test  # red/green proof the check fires
#
# Env override (for experiments, not for CI): GROWTH_CEILINGS=<tsv file>.
# cli/ and operator/ are separate Go modules and are not measured.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
measure="$here/growth_measure.py"
ceilings="${GROWTH_CEILINGS:-$here/growth-ceilings.tsv}"
rel_ceilings="scripts/ci/growth-ceilings.tsv"

run_check() { # ceilings_file [base_ceilings_file]
  if [ -n "${2:-}" ]; then
    python3 -I "$measure" --root "$root" --check --ceilings "$1" --base-ceilings "$2"
  else
    python3 -I "$measure" --root "$root" --check --ceilings "$1"
  fi
}

# verdict rc out: print the verdict, exit. Exit 1 with a "FAIL <pkg>: ..." line is the
# ceiling verdict. Anything else (go list failed, python3 missing or crashed, a malformed
# ceilings file) is a tool failure: say so, and do not tell the author their package
# outgrew a ceiling.
verdict() {
  local rc="$1" out="$2"
  if [ "$rc" -eq 0 ]; then
    echo "$out"
    echo "growth-guards OK"
    exit 0
  fi
  echo "$out"
  if [ "$rc" -ne 1 ] || ! grep -q '^FAIL ' <<<"$out"; then
    echo "growth-guards ERROR: the measurement itself failed (exit $rc, no ceiling verdict); see the error above. This is a tool failure, not a package outgrowing its ceiling." >&2
    exit 2
  fi
  cat >&2 <<EOT

growth-guards FAILED: a package outgrew its ceiling (lines above say which, by how much and how to raise it).
What to do next:
  1. Split the package: move the new code into a new sub-package, or a leaf package
     with a narrow interface, instead of adding to the one that is already big/central.
  2. If the growth is intended, edit the package's row in $rel_ceilings in this PR:
     new number AND a new reason (a raised ceiling with the old reason fails --ratchet).
  3. Rule and numbers: docs/ARCHITECTURE.md, "Growth ceilings".
EOT
  exit 1
}

case "${1:-}" in
  --print)
    python3 -I "$measure" --root "$root" --table files --top 25
    exit 0
    ;;
  --ratchet)
    ref="${2:-origin/main}"
    # An unknown or unfetched ref is a tool failure (exit 2), never "no ratchet": only a ref that
    # resolves and lacks the file (first introduction) skips the comparison.
    if ! git -C "$root" rev-parse --verify --quiet "$ref^{commit}" >/dev/null; then
      echo "growth-guards ERROR: ref $ref not found (fetch it; use fetch-depth: 0)" >&2
      exit 2
    fi
    base_file="$(mktemp "${TMPDIR:-/tmp}/growth-base.XXXXXX")"
    trap 'rm -f "$base_file"' EXIT
    base="$base_file"
    if git -C "$root" cat-file -e "$ref:$rel_ceilings" 2>/dev/null; then
      git -C "$root" show "$ref:$rel_ceilings" >"$base_file" ||
        { echo "growth-guards ERROR: cannot read $rel_ceilings at $ref" >&2; exit 2; }
    else
      echo "growth-guards: $ref has no $rel_ceilings (first introduction): ratchet comparison skipped, ceilings still checked" >&2
      base=""
    fi
    echo "growth-guards: ratchet against ${base:+$ref}${base:-nothing} (measuring, a few seconds)" >&2
    rc=0
    out="$(run_check "$ceilings" "$base")" || rc=$?
    verdict "$rc" "$out"
    ;;
  --self-test)
    echo "growth-guards self-test: measuring (go list ./... takes a few seconds)" >&2
    work="$(mktemp -d "${TMPDIR:-/tmp}/growth-selftest.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    rows="$(python3 -I "$measure" --root "$root" --json)"
    # pick the package with most files and the one with most dependents
    read -r pkg_f worst_f < <(python3 -I -c 'import json,sys; r=max(json.load(sys.stdin), key=lambda r:(r["files"],r["pkg"])); print(r["pkg"], r["files"])' <<<"$rows")
    read -r pkg_d worst_d < <(python3 -I -c 'import json,sys; r=max(json.load(sys.stdin), key=lambda r:(r["dependents"],r["pkg"])); print(r["pkg"], r["dependents"])' <<<"$rows")
    # mk file filesPkg filesCeil depsPkg depsCeil: every measured package at its own value except
    # the two named ones, plus a *default row. Env: MK_DEFAULT=<files>,<deps> (default 25,20),
    # MK_SKIP=<pkg> (no row for it), MK_REASON_PKG/MK_REASON (that row's reason text).
    mk() { # file filesPkg filesCeil depsPkg depsCeil
      printf '%s\n' "$rows" | python3 -I -c '
import json,os,sys
out,fp,fc,dp,dc=sys.argv[1:6]
df,dd=os.environ.get("MK_DEFAULT","25,20").split(",")
skip,rp,rt=os.environ.get("MK_SKIP",""),os.environ.get("MK_REASON_PKG",""),os.environ.get("MK_REASON","self-test")
rows=json.load(sys.stdin)
with open(out,"w") as f:
    f.write("package\tmax_files\tmax_dependents\treason\n*default\t%s\t%s\tself-test default\n"%(df,dd))
    for r in rows:
        if r["pkg"]==skip:
            continue
        mf=int(fc) if r["pkg"]==fp else r["files"]
        md=int(dc) if r["pkg"]==dp else r["dependents"]
        f.write("%s\t%d\t%d\t%s\n"%(r["pkg"],mf,md,rt if r["pkg"]==rp else "self-test"))
' "$@"
    }
    fail() { echo "SELF-TEST FAIL: $1" >&2; exit 1; }
    # green: every ceiling equal to the real value passes
    mk "$work/exact.tsv" "$pkg_f" "$worst_f" "$pkg_d" "$worst_d"
    run_check "$work/exact.tsv" >/dev/null || fail "ceilings equal to the real values failed"
    # red: the two worst packages one below their own ceiling must fail, name the package,
    # the value, the ceiling and how to raise it
    mk "$work/red.tsv" "$pkg_f" "$((worst_f - 1))" "$pkg_d" "$((worst_d - 1))"
    if out="$(run_check "$work/red.tsv")"; then fail "ceilings one below the real maximum did not fail"; fi
    grep -q "^FAIL $pkg_f: $worst_f non-test .go files, ceiling $((worst_f - 1)) from its row (over by 1" <<<"$out" ||
      fail "files failure line missing or does not name package/value/ceiling: $out"
    grep -q "^FAIL $pkg_d: $worst_d transitive dependents, ceiling $((worst_d - 1)) from its row (over by 1" <<<"$out" ||
      fail "dependents failure line missing or does not name package/value/ceiling: $out"
    grep -q "set max_files to $worst_f and write in the reason column" <<<"$out" ||
      fail "failure line does not say how to raise the ceiling: $out"
    # a package that is over its own ceiling must fail even when a bigger package passes
    # (the old global ceiling hid exactly this): lower only one small package
    small="$(python3 -I -c 'import json,sys; r=[r for r in json.load(sys.stdin) if r["files"]>=2]; print(min(r,key=lambda r:(r["files"],r["pkg"]))["pkg"])' <<<"$rows")"
    mk "$work/small.tsv" "$small" 0 "$pkg_d" "$worst_d"
    if out="$(run_check "$work/small.tsv")"; then fail "a small package over its own row did not fail"; fi
    grep -q "^FAIL $small: " <<<"$out" || fail "failure for the small package $small missing: $out"
    [ "$(grep -c '^FAIL ' <<<"$out")" -eq 1 ] || fail "more than the one overshooting package failed: $out"
    # a package without a row falls back to the *default row
    MK_SKIP="$small" MK_DEFAULT=0,0 mk "$work/norow.tsv" "$pkg_f" "$worst_f" "$pkg_d" "$worst_d"
    if out="$(run_check "$work/norow.tsv")"; then fail "a package without a row passed a zero default"; fi
    grep -q "^FAIL $small: .*from the \*default row (no row for this package)" <<<"$out" ||
      fail "a package without a row did not fail against the *default row: $out"
    # malformed ceilings are a tool failure (exit 2), never a verdict and never green
    printf 'package\tmax_files\tmax_dependents\treason\n*default\t25\t20\tx\n%s\t5\t5\t\n' "$pkg_f" >"$work/noreason.tsv"
    rc=0; out="$(run_check "$work/noreason.tsv" 2>&1)" || rc=$?
    { [ "$rc" -eq 2 ] && grep -q "has no reason" <<<"$out"; } || fail "a row without a reason was accepted (rc=$rc): $out"
    printf 'package\tmax_files\tmax_dependents\treason\n%s\t5\t5\tx\n' "$pkg_f" >"$work/nodefault.tsv"
    rc=0; out="$(run_check "$work/nodefault.tsv" 2>&1)" || rc=$?
    { [ "$rc" -eq 2 ] && grep -q "no \*default row" <<<"$out"; } || fail "a file without a *default row was accepted (rc=$rc): $out"
    # ratchet: raising a ceiling with the old reason is red, with a new reason green, lowering green
    mk "$work/base.tsv" "$pkg_f" "$((worst_f - 1))" "$pkg_d" "$worst_d"
    if out="$(run_check "$work/exact.tsv" "$work/base.tsv")"; then fail "a raised ceiling with an unchanged reason passed the ratchet"; fi
    grep -q "^FAIL $pkg_f: ceiling raised (max_files $((worst_f - 1)) -> $worst_f) but the reason column is unchanged" <<<"$out" ||
      fail "ratchet failure does not name the package and the raise: $out"
    MK_REASON_PKG="$pkg_f" MK_REASON="grew for a recorded reason" mk "$work/reasoned.tsv" "$pkg_f" "$worst_f" "$pkg_d" "$worst_d"
    run_check "$work/reasoned.tsv" "$work/base.tsv" >/dev/null || fail "a raised ceiling with a new reason failed the ratchet"
    # ratchet: deleting a row of a measured package raises its ceiling to the *default row: red.
    # (the default 25,20 is above the small package's own row, which sits at its measured value)
    MK_SKIP="$small" mk "$work/cur-norow.tsv" "$pkg_f" "$worst_f" "$pkg_d" "$worst_d"
    if out="$(run_check "$work/cur-norow.tsv" "$work/exact.tsv")"; then fail "a deleted row of a measured package passed the ratchet"; fi
    grep -q "^FAIL $small: row removed, ceiling now the \*default row (max_files " <<<"$out" ||
      fail "ratchet failure for a deleted row does not name the package: $out"
    # a deleted row of a package that is no longer measured is not a failure
    { cat "$work/exact.tsv"; printf 'internal/growth-selftest-gone\t1\t1\tself-test\n'; } >"$work/base-gone.tsv"
    out="$(run_check "$work/exact.tsv" "$work/base-gone.tsv")" || fail "a deleted row of an unmeasured package failed the ratchet: $out"
    # the ratchet itself must fail closed: an unknown ref is exit 2, not "no ratchet"
    rc=0; out="$("$0" --ratchet refs/heads/growth-selftest-no-such-ref 2>&1)" || rc=$?
    { [ "$rc" -eq 2 ] && grep -q "not found" <<<"$out"; } || fail "an unknown ratchet ref did not exit 2 with 'not found' (rc=$rc): $out"
    # ...while a ref that resolves and predates the file (first introduction) still skips with a note
    first="$(git -C "$root" rev-list --max-parents=0 HEAD 2>/dev/null | tail -n 1)"
    if [ -n "$first" ] && ! git -C "$root" cat-file -e "$first:$rel_ceilings" 2>/dev/null; then
      rc=0; out="$("$0" --ratchet "$first" 2>&1)" || rc=$?
      { [ "$rc" -eq 0 ] && grep -q "first introduction" <<<"$out"; } || fail "a ratchet ref without the file did not skip with a note (rc=$rc): $out"
    fi
    # the real file: green on this tree and every row has a reason (load_ceilings enforces it)
    run_check "$ceilings" >/dev/null || fail "the real $rel_ceilings is red on this tree"
    echo "growth-guards self-test OK: red one below the real maximum (files $worst_f in $pkg_f, dependents $worst_d in $pkg_d), red for a small package over its own row, *default fallback, malformed file rejected (exit 2), ratchet red without a new reason and for a deleted row, unknown ratchet ref exit 2, green at max and on the real ceilings file"
    exit 0
    ;;
  "") ;;
  *) echo "usage: $0 [--print|--self-test|--ratchet [REF]]" >&2; exit 2 ;;
esac

echo "growth-guards: per-package ceilings from $rel_ceilings (measuring, a few seconds)" >&2
rc=0
out="$(run_check "$ceilings")" || rc=$?
verdict "$rc" "$out"
