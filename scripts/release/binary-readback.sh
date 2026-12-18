#!/usr/bin/env bash
# scripts/release/binary-readback.sh -- compare what a built binary reports with what the release
# claims about it (RELEASE-HONEST-1, F-17).
#
#   binary-readback.sh sbom BINARY SBOM.cdx.json
#   binary-readback.sh keys BINARY [KEYS_DIR]        (KEYS_DIR default: deploy/trust)
#   binary-readback.sh --self-test
#
# sbom  The Go modules the binary was linked from (`go version -m BINARY`: its main module and every
#       `dep` line) must equal the module set of the CycloneDX SBOM generated for it, by path and, where
#       the binary records a real version, by version. A module the SBOM omits is a vulnerability scan
#       that cannot see a linked dependency; one it adds is an SBOM that describes another build. The
#       Go standard library entry ("std") and local replacements (version "(devel)") are compared by
#       path only. Nothing is read from source: both sides come from artefacts of the same build.
# keys  The trust keys embedded in the binary (pkg/trust updateKeysB64 / licenseKeysB64, set by -X
#       ldflags) are read back from the binary and must equal the key files in KEYS_DIR (update.pub,
#       license.pub, read with trust-keys.sh spec, exactly as the Makefile embeds them). The binary
#       side is every Go string variable whose exact value has the "id=base64[,id=base64]" shape
#       (scripts/release/readbackkeys: string headers in the data sections, ELF and Mach-O), not a
#       grep of the raw bytes: Go packs literals without separators, and in the server binaries
#       neighbouring literals read as one 44-character id=value pair (READBACK-KEYS-1). A key id in
#       the files and not in the binary, or in the binary and not in the files, a changed value or a
#       malformed embedded list fails. A binary built without keys carries none and passes only when
#       the files are empty. `go version -m` does not record -ldflags here (-trimpath), so the
#       binary is the evidence.
#
# What it does not do: it does not prove the SBOM's licence data or hashes, and it cannot tell which
# of two embedded lists is the update list; it compares both lists as whole strings, so a key moved
# between purposes is not detected (the existing trustembed tests prove purpose by behaviour). Needs bash, go, jq, grep. Read-only.
#
# Exit: 0 equal | 1 differ (the difference is printed) | 2 usage or unreadable input
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/binary-readback.sh"

die() { echo "binary-readback: $*" >&2; exit 2; }

# module_set BINARY: "path<TAB>version" per module the binary links; version "-" for the main module of
# the binary, "(devel)" kept for local replacements.
binary_modules() {
    go version -m "$1" | awk -F'\t' '
        function flush() { if (path != "") print path "\t" ver; path = "" }
        $2 == "mod" { flush(); print $3 "\t-"; next }
        $2 == "dep" { flush(); path = $3; ver = $4; next }
        $2 == "=>" && path != "" { ver = ($5 == "(devel)" || $3 ~ /^\.\.?\//) ? "(devel)" : $4; flush(); next }
        { flush() }
        END { flush() }'
}

# sbom_modules SBOM: the same shape from the CycloneDX document (metadata.component and components).
sbom_modules() {
    jq -r '[.metadata.component?, (.components // [])[]] | map(select(. != null and .name != "std")) | .[] | "\(.name)\t\(.version // "-")"' "$1"
}

# normalise: versions only count when both sides carry a real one; "(devel)", "-" and pseudo versions
# of local modules compare by path.
cmd_sbom() {
    [ $# -eq 2 ] || die "usage: sbom BINARY SBOM.cdx.json"
    [ -f "$1" ] || die "no such binary: $1"
    [ -f "$2" ] || die "no such SBOM: $2"
    command -v jq >/dev/null || die "jq is required"
    local tmp bin sbom
    tmp=$(mktemp -d)
    binary_modules "$1" | sort -u >"$tmp/bin.tsv"
    sbom_modules "$2" | sort -u >"$tmp/sbom.tsv"
    [ -s "$tmp/bin.tsv" ] || die "$1 reports no modules (not a Go binary?)"
    [ -s "$tmp/sbom.tsv" ] || die "$2 lists no components"
    # The SBOM's main component is the binary's main module, whatever version string it carries.
    awk -F'\t' '$2 == "-" { print $1 }' "$tmp/bin.tsv" >"$tmp/main.txt"
    awk -F'\t' -v mains="$tmp/main.txt" '
        BEGIN { while ((getline m < mains) > 0) main[m] = 1 }
        { v = $2; if (v == "(devel)" || v == "-" || v ~ /^v0\.0\.0-0001/ || ($1 in main)) v = "*" ; print $1 "\t" v }' "$tmp/bin.tsv" | sort -u >"$tmp/bin.n"
    # A module the binary links from a local directory (replace => ../, version "*" above) carries no
    # real version in the binary, while cyclonedx-gomod names it by a pseudo version derived from the
    # git checkout of that directory (v0.97.1-0.<date>-<sha>, seen in the v0.98.0 rehearsal on the CLI
    # SBOM): compare those paths by path on the SBOM side too.
    awk -F'\t' '$2 == "*" { print $1 }' "$tmp/bin.n" >"$tmp/local.txt"
    awk -F'\t' -v mains="$tmp/main.txt" -v locals="$tmp/local.txt" '
        BEGIN { while ((getline m < mains) > 0) main[m] = 1; while ((getline m < locals) > 0) loc[m] = 1 }
        { v = $2; if (v == "(devel)" || v == "-" || v ~ /^v0\.0\.0-0001/ || ($1 in main) || ($1 in loc)) v = "*" ; print $1 "\t" v }' "$tmp/sbom.tsv" | sort -u >"$tmp/sbom.n"
    # A module recorded under two version spellings on one side collapses on path for "*" entries.
    bin=$(wc -l <"$tmp/bin.n" | tr -d ' ')
    sbom=$(wc -l <"$tmp/sbom.n" | tr -d ' ')
    if diff -u "$tmp/bin.n" "$tmp/sbom.n" >"$tmp/diff.txt"; then
        echo "binary-readback: sbom OK: $bin modules in $(basename "$1") = $sbom components in $(basename "$2")"
        rm -rf "$tmp"
        return 0
    fi
    echo "binary-readback: sbom DIFFERS for $(basename "$1") vs $(basename "$2") ('-' only in the binary's module list, '+' only in the SBOM):" >&2
    grep -E '^[-+][^-+]' "$tmp/diff.txt" >&2 || true
    rm -rf "$tmp"
    return 1
}

cmd_keys() {
    [ $# -ge 1 ] && [ $# -le 2 ] || die "usage: keys BINARY [KEYS_DIR]"
    local bin=$1 dir=${2:-$ROOT/deploy/trust} tmp abs
    [ -f "$bin" ] || die "no such binary: $bin"
    abs="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
    tmp=$(mktemp -d)
    # --release: a key file line that spec would drop (a stray ";", a typographic quote, a
    # byte-order mark) fails here, with spec's message naming the line, instead of being left out
    # of both the files' side and the binary's side and comparing equal.
    : >"$tmp/want.raw"
    for p in update license; do
        if ! sh "$HERE/trust-keys.sh" spec --release "$dir/$p.pub" >>"$tmp/want.raw"; then
            rm -rf "$tmp"
            die "$dir/$p.pub has a line the release build would drop (above)"
        fi
    done
    grep -v '^$' "$tmp/want.raw" | sort >"$tmp/want.txt" || true
    echo "binary-readback: reading the embedded key lists of $(basename "$bin")" >&2
    if ! go -C "$ROOT" run ./scripts/release/readbackkeys "$abs" >"$tmp/have.raw" 2>"$tmp/err.txt"; then
        cat "$tmp/err.txt" >&2
        rm -rf "$tmp"
        die "cannot read the key lists of $bin"
    fi
    sort -u "$tmp/have.raw" >"$tmp/have.txt"
    if diff -u "$tmp/want.txt" "$tmp/have.txt" >"$tmp/diff.txt"; then
        echo "binary-readback: keys OK: $(basename "$bin") embeds exactly the $(wc -l <"$tmp/want.txt" | tr -d ' ') key list(s) of $dir"
        rm -rf "$tmp"
        return 0
    fi
    echo "binary-readback: keys DIFFER for $(basename "$bin") vs $dir ('-' only in the key files, '+' only embedded in the binary):" >&2
    grep -E '^[-+][^-+]' "$tmp/diff.txt" >&2 || true
    rm -rf "$tmp"
    return 1
}

# --- self-test ---------------------------------------------------------------------------------------
# Builds the CLI natively with make build-cli (no Docker), with the key files of a temp directory, and
# calibrates both comparisons red and green: the SBOM fixtures are written from the built binary's own
# module list (the real generator, cyclonedx-gomod, is a release-time tool and is not needed here), then
# mutated the way F-17 describes.
cmd_selftest() {
    local work fails=0 bin keys
    work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    check() { # NAME RC(0 = pass)
        if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; fails=$((fails + 1)); fi
    }
    expect() { # NAME WANT_RC CMD...: run, require the exit status
        local name=$1 want=$2 rc=0
        shift 2
        "$@" >"$work/out.txt" 2>&1 || rc=$?
        if [ "$rc" -eq "$want" ]; then check "$name" 0; else cat "$work/out.txt"; check "$name (exit $rc, want $want)" 1; fi
    }
    local upd='upd-2026=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM=' upd2='upd-2027=hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk=' lic='lic-2026=g/ivO0JTDk2u42W3ZRojV/w3rUZSVQ5ToP0j+BuEXgA='
    keys="$work/keys"
    mkdir -p "$keys"
    printf '%s\n%s\n' "$upd" "$upd2" >"$keys/update.pub"
    printf '%s\n' "$lic" >"$keys/license.pub"
    mkdir -p "$work/nokeys"

    # make build-cli wants BUILD_DIR relative to the repo: build under .scratch and copy out.
    mkdir -p "$ROOT/.scratch"
    local bd
    bd=".scratch/readback-$$"
    make -s -C "$ROOT" build-cli BUILD_DIR="$bd" BINARY_CLI=keyorix TRUST_KEYS_DIR="$keys" >"$work/build.log" 2>&1 || { cat "$work/build.log"; die "make build-cli failed"; }
    cp "$ROOT/$bd/keyorix" "$work/keyorix"
    make -s -C "$ROOT" build-cli BUILD_DIR="$bd" BINARY_CLI=keyorix TRUST_KEYS_DIR="$work/nokeys" >"$work/build.log" 2>&1 || { cat "$work/build.log"; die "make build-cli (no keys) failed"; }
    cp "$ROOT/$bd/keyorix" "$work/keyorix-nokeys"
    rm -f "$ROOT/$bd/keyorix"
    rmdir "$ROOT/$bd" 2>/dev/null || true
    bin="$work/keyorix"

    # keys
    expect "keys: binary built from the key files embeds exactly them" 0 "$SELF" keys "$bin" "$keys"
    expect "keys: a key id in the files but not in the binary fails (a key added after the build)" 1 "$SELF" keys "$work/keyorix-nokeys" "$keys"
    mkdir -p "$work/extra"
    printf '%s\n%s\n%s\n' "$upd" "$upd2" 'upd-2028=Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM=' >"$work/extra/update.pub"
    printf '%s\n' "$lic" >"$work/extra/license.pub"
    expect "keys: a key id changed or added in the files after the build fails" 1 "$SELF" keys "$bin" "$work/extra"
    mkdir -p "$work/fewer"
    printf '%s\n' "$upd" >"$work/fewer/update.pub"
    printf '%s\n' "$lic" >"$work/fewer/license.pub"
    expect "keys: a key embedded in the binary but absent from the files (revoked after the build) fails" 1 "$SELF" keys "$bin" "$work/fewer"
    expect "keys: a keyless binary matches empty key files" 0 "$SELF" keys "$work/keyorix-nokeys" "$work/nokeys"

    # sbom: a fixture in the shape cyclonedx-gomod writes, from the binary's own module list
    go version -m "$bin" | awk -F'\t' '$2 == "dep" { print $3 "\t" $4 }' | grep -v 'keyorixhq/keyorix	' >"$work/deps.tsv" || true
    local main
    main=$(go version -m "$bin" | awk -F'\t' '$2 == "mod" { print $3 }')
    jq -Rn --arg main "$main" '
        [inputs | split("\t") | {type: "library", name: .[0], version: .[1], purl: ("pkg:golang/" + .[0] + "@" + .[1])}] as $deps
        | {bomFormat: "CycloneDX", specVersion: "1.5",
           metadata: {component: {type: "application", name: $main, version: "(devel)"}},
           components: ([{type: "library", name: "std", version: "go1.27"}, {type: "library", name: "github.com/keyorixhq/keyorix", version: "v0.97.1-0.20261125191533-2695b6f52e0d"}] + $deps)}' <"$work/deps.tsv" >"$work/good.cdx.json"
    expect "sbom: an SBOM listing every linked module equals the binary" 0 "$SELF" sbom "$bin" "$work/good.cdx.json"
    jq '.components |= map(select(.name != "github.com/spf13/cobra"))' "$work/good.cdx.json" >"$work/omit.cdx.json"
    expect "sbom: an SBOM that omits a linked module (github.com/spf13/cobra) fails" 1 "$SELF" sbom "$bin" "$work/omit.cdx.json"
    jq '.components += [{type: "library", name: "github.com/example/not-linked", version: "v1.0.0"}]' "$work/good.cdx.json" >"$work/extra.cdx.json"
    expect "sbom: an SBOM that lists a module the binary does not link fails" 1 "$SELF" sbom "$bin" "$work/extra.cdx.json"
    jq '.components |= map(if .name == "github.com/google/uuid" then .version = "v1.5.0" else . end)' "$work/good.cdx.json" >"$work/ver.cdx.json"
    expect "sbom: an SBOM that names another version of a linked module fails" 1 "$SELF" sbom "$bin" "$work/ver.cdx.json"

    [ "$fails" -eq 0 ] || { echo "binary-readback selftest: $fails case(s) failed"; return 1; }
    echo "binary-readback selftest: all cases green"
}

case "${1:-}" in
sbom) shift; cmd_sbom "$@" ;;
keys) shift; cmd_keys "$@" ;;
--self-test) cmd_selftest ;;
*) die "usage: binary-readback.sh sbom BINARY SBOM | keys BINARY [KEYS_DIR] | --self-test" ;;
esac
