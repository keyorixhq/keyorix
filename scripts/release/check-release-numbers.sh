#!/usr/bin/env bash
# scripts/release/check-release-numbers.sh -- the schema-epoch and SBOM numbers the release docs quote
# must equal the numbers the code and the Makefile produce (RELEASE-HONEST-1, F-19).
#
#   check-release-numbers.sh [--root DIR]      check the tree at DIR (default: this repository)
#   check-release-numbers.sh --self-test       calibrate the checks red and green on a temp copy
#
# Derived, never typed:
#   EPOCH   `const currentSchemaEpoch = N` in internal/storage/factory_schema_epoch.go
#   PROTO   `const dekRotationProtocol = N` in internal/encryption/rotation_protocol.go
#   SBOMS   Makefile recipe lines running `cyclonedx-gomod app` (one Go SBOM per shipped binary)
#   LINKS   Makefile recipe lines running `node scripts/link-sbom.mjs` (frontend SBOM linked into each
#           server Go SBOM)
# Quoted, and compared:
#   docs/operator/upgrade-rollback.md   the `main` row of the epoch table names EPOCH
#   docs/upgrading.md section 7         "today `main`, schema epoch N" names EPOCH, "records (N today, v0.97.0
#                                       implements" names PROTO (the two numbers #6452 found stale)
#   docs/operator/upgrade-rollback.md   "records DEK rotation protocol N" names PROTO
#   docs/adr-101-...floor.md            no "(it is now N" with N other than EPOCH
#   docs/adr-073-...coverage.md         the `release-counts:` marker equals SBOMS and LINKS
#   docs/releases/RELEASE-CHECKLIST.md  "Expect N binaries, N SBOMs" has N = SBOMS
#   SECURITY.md                         "N total" = SBOMS and "All N SBOMs" = SBOMS + 1 (the frontend one)
# A document that does not carry the sentence it is checked for FAILS: a reworded sentence must not turn
# the check into a silent pass. What it does not check: prose that mentions an old epoch of an old release
# (v0.97.0 really is epoch 10) or the counts the ADR recorded when it was decided.
#
# Exit: 0 all equal | 1 a number differs or a sentence is missing | 2 usage
# shellcheck disable=SC2016,SC2012 # backticks are literal markdown; ls on a one-file glob
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

fails=0
bad() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }

first_num() { # FILE REGEX-with-one-group: the number captured by the first match, or nothing
    sed -n -E "s/$2/\\1/p" "$1" | head -n 1
}

check_tree() {
    local root=$1 f epoch proto sboms links n
    f="$root/internal/storage/factory_schema_epoch.go"
    [ -f "$f" ] || { echo "no $f" >&2; exit 2; }
    epoch=$(first_num "$f" '^const currentSchemaEpoch = ([0-9]+).*')
    [ -n "$epoch" ] || bad "$f: no 'const currentSchemaEpoch = N'"
    f="$root/internal/encryption/rotation_protocol.go"
    [ -f "$f" ] || { echo "no $f" >&2; exit 2; }
    proto=$(first_num "$f" '^const dekRotationProtocol = ([0-9]+).*')
    [ -n "$proto" ] || bad "$f: no 'const dekRotationProtocol = N'"
    sboms=$(grep -c -E '^	[^#]*cyclonedx-gomod app -json' "$root/Makefile" || true)
    links=$(grep -c -E '^	node scripts/link-sbom\.mjs ' "$root/Makefile" || true)
    [ "$sboms" -gt 0 ] && [ "$links" -gt 0 ] || bad "Makefile: found $sboms Go SBOM and $links link recipe lines"
    echo "derived: schema epoch $epoch, DEK rotation protocol $proto, $sboms Go SBOMs, $links frontend links"

    f="$root/docs/operator/upgrade-rollback.md"
    n=$(first_num "$f" '^\| `main`[^|]*\| ([0-9]+) \|.*')
    if [ -z "$n" ]; then bad "$f: no table row '| \`main\` ... | <epoch> |'"; elif [ "$n" != "$epoch" ]; then bad "$f: the main row says schema epoch $n, the code says $epoch"; fi

    f="$root/docs/UPGRADING.md"
    n=$(first_num "$f" '.*today `main`, schema epoch ([0-9]+).*')
    if [ -z "$n" ]; then bad "$f: no 'today \`main\`, schema epoch N' in section 7"; elif [ "$n" != "$epoch" ]; then bad "$f: section 7 says main is at schema epoch $n, the code says $epoch"; fi
    n=$(first_num "$f" '.*records \(([0-9]+) today, v0\.97\.0 implements.*')
    if [ -z "$n" ]; then bad "$f: no 'records (N today, v0.97.0 implements' in section 7"; elif [ "$n" != "$proto" ]; then bad "$f: section 7 says DEK rotation protocol $n today, the code says $proto"; fi
    n=$(first_num "$root/docs/operator/upgrade-rollback.md" '.*records DEK rotation protocol ([0-9]+) \.\.\..*')
    if [ -z "$n" ]; then bad "docs/operator/upgrade-rollback.md: no 'records DEK rotation protocol N ...'"; elif [ "$n" != "$proto" ]; then bad "docs/operator/upgrade-rollback.md: says DEK rotation protocol $n, the code says $proto"; fi

    f=$(ls "$root"/docs/adr-101-*.md 2>/dev/null | head -n 1)
    if [ -z "$f" ]; then bad "docs/adr-101-*.md not found"; else
        n=$(grep -o -E '\(it is now [0-9]+' "$f" | grep -o -E '[0-9]+' | head -n 1 || true)
        if [ -n "$n" ] && [ "$n" != "$epoch" ]; then bad "$f: says the epoch 'is now $n', the code says $epoch"; fi
    fi

    f=$(ls "$root"/docs/adr-073-*.md 2>/dev/null | head -n 1)
    if [ -z "$f" ]; then bad "docs/adr-073-*.md not found"; else
        n=$(first_num "$f" '.*release-counts: go-sboms=([0-9]+) links=[0-9]+.*')
        if [ -z "$n" ]; then bad "$f: no 'release-counts: go-sboms=N links=M' marker"; elif [ "$n" != "$sboms" ]; then bad "$f: marker says $n Go SBOMs, the Makefile makes $sboms"; fi
        n=$(first_num "$f" '.*release-counts: go-sboms=[0-9]+ links=([0-9]+).*')
        if [ -n "$n" ] && [ "$n" != "$links" ]; then bad "$f: marker says $n links, the Makefile makes $links"; fi
    fi

    f="$root/docs/releases/RELEASE-CHECKLIST.md"
    n=$(first_num "$f" '^Expect [0-9]+ binaries, ([0-9]+) SBOMs.*')
    if [ -z "$n" ]; then bad "$f: no 'Expect N binaries, N SBOMs'"; elif [ "$n" != "$sboms" ]; then bad "$f: expects $n SBOMs, the Makefile makes $sboms"; fi

    f="$root/SECURITY.md"
    n=$(grep -o -E '[0-9]+ total across' "$f" | grep -o -E '^[0-9]+' | head -n 1 || true)
    if [ -z "$n" ]; then bad "$f: no 'N total across'"; elif [ "$n" != "$sboms" ]; then bad "$f: says $n SBOMs total, the Makefile makes $sboms"; fi
    n=$(grep -o -E 'All [0-9]+ SBOMs' "$f" | grep -o -E '[0-9]+' | head -n 1 || true)
    if [ -z "$n" ]; then bad "$f: no 'All N SBOMs'"; elif [ "$n" != "$((sboms + 1))" ]; then bad "$f: says all $n SBOMs, the Makefile makes $sboms plus the frontend one"; fi
}

selftest() {
    local work rc st=0
    work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    mkdir -p "$work/g/internal/storage" "$work/g/internal/encryption" "$work/g/docs/operator" "$work/g/docs/releases"
    for p in Makefile SECURITY.md internal/storage/factory_schema_epoch.go internal/encryption/rotation_protocol.go docs/UPGRADING.md docs/operator/upgrade-rollback.md docs/releases/RELEASE-CHECKLIST.md; do cp "$ROOT/$p" "$work/g/$p"; done
    cp "$ROOT"/docs/adr-101-*.md "$ROOT"/docs/adr-073-*.md "$work/g/docs/"
    run() { # NAME WANT(0|1) ROOT
        local rc=0
        "$HERE/check-release-numbers.sh" --root "$3" >"$work/out.txt" 2>&1 || rc=$?
        if [ "$rc" -eq "$2" ]; then echo "PASS: $1"; else cat "$work/out.txt"; echo "FAIL: $1 (exit $rc, want $2)"; st=1; fi
    }
    mut() { # NAME FILE SED-EXPR: copy the good tree, edit one file, expect failure
        rm -rf "$work/m" && cp -R "$work/g" "$work/m"
        sed -E -i.bak "$3" "$work/m/$2"
        cmp -s "$work/g/$2" "$work/m/$2" && { echo "FAIL: $1: the mutation changed nothing"; st=1; return; }
        run "$1" 1 "$work/m"
    }
    run "this tree: every quoted number equals the derived one" 0 "$work/g"
    mut "epoch table row for main says another epoch" docs/operator/upgrade-rollback.md 's/^(\| `main`[^|]*\| )[0-9]+/\199/'
    mut "UPGRADING section 7 names the epoch main was at before #6452 (17)" docs/UPGRADING.md 's/(today `main`, schema epoch )[0-9]+/\117/'
    mut "UPGRADING section 7 names the DEK protocol main was at before #6452 (4)" docs/UPGRADING.md 's/(records \()[0-9]+( today, v0\.97\.0 implements)/\14\2/'
    mut "upgrade-rollback.md names another DEK protocol" docs/operator/upgrade-rollback.md 's/(records DEK rotation protocol )[0-9]+/\14/'
    mut "ADR-101 says the epoch 'is now' another number" "$(cd "$work/g" && ls docs/adr-101-*.md)" 's/\(the current number is/(it is now 9, the current number is/'
    mut "ADR-073 marker with another SBOM count" "$(cd "$work/g" && ls docs/adr-073-*.md)" 's/go-sboms=[0-9]+/go-sboms=8/'
    mut "ADR-073 marker with another link count" "$(cd "$work/g" && ls docs/adr-073-*.md)" 's/links=[0-9]+/links=4/'
    mut "checklist expects another SBOM count" docs/releases/RELEASE-CHECKLIST.md 's/^(Expect [0-9]+ binaries, )[0-9]+/\115/'
    mut "SECURITY.md quotes another total" SECURITY.md 's/[0-9]+ total across/8 total across/'
    mut "SECURITY.md quotes another 'All N SBOMs'" SECURITY.md 's/All [0-9]+ SBOMs/All 14 SBOMs/'
    mut "a Makefile Go SBOM recipe line removed (the docs now over-count)" Makefile '/cyclonedx-gomod app .*BINARY_SERVER\)_darwin_arm64_sbom/d'
    mut "the sentence a number is read from is reworded away" SECURITY.md 's/All [0-9]+ SBOMs/Every SBOM/'
    [ "$st" -eq 0 ] && echo "check-release-numbers selftest: all cases green"
    return "$st"
}

case "${1:-}" in
--self-test) selftest ;;
--root) [ $# -eq 2 ] || { echo "usage: check-release-numbers.sh [--root DIR] | --self-test" >&2; exit 2; }; check_tree "$2" ;;
"") check_tree "$ROOT" ;;
*) echo "usage: check-release-numbers.sh [--root DIR] | --self-test" >&2; exit 2 ;;
esac
[ "$fails" -eq 0 ] || exit 1
echo "check-release-numbers: OK"
