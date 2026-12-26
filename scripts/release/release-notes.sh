#!/usr/bin/env bash
# scripts/release/release-notes.sh -- the GitHub Release body for a tag (REL-NOTES-LIMIT-1).
#
# GitHub rejects a release body over 125000 characters (HTTP 422 "body is too long"). v0.97.0-rc.1
# failed that way: --generate-notes over ~1000 merged PRs. release.yml calls this script and passes
# the result to `gh release create --notes-file`, so the body is decided and bounded in one place.
#
# Usage:
#   release-notes.sh <tag> <previous-tag> <owner/repo>   body on stdout; non-zero if it cannot be bounded
#   release-notes.sh --previous-tag <tag>                reads tag names on stdin, prints the newest
#                                                        FINAL tag below <tag> (an rc compares against
#                                                        the final before its own version)
#
# Body rules:
#   *-rc.*   fixed short text plus a compare link (the workflow also marks the release a pre-release);
#   final    docs/releases/<tag>.md if it exists (fails if it is 125000+ characters: never cut an
#            author-written file silently), else the GitHub-generated notes, cut at a line boundary
#            so the body, including the trailing "Full list: <compare URL>" line, stays under
#            RELNOTES_TARGET characters (default 100000).
# Pre-1.0 (ADR-067): a final tag below v1.0.0 starts with the fixed notice that no support period is
# declared and that the tag is a development tag; the notice counts against the length limits.
# Trust key fingerprints (TRUST-FP-RELEASE-1): a final tag whose environment has TRUST_FINGERPRINTS_REF
# (the reference file of `make trust-fingerprints-check`) gets the update-key and licence-key fingerprints
# block after the notice, from trust-fingerprints.sh notes-ref. An rc body stays the fixed short text.
# Characters, not bytes. Test hooks: RELNOTES_GENERATED_FILE replaces the `gh api` call,
# RELNOTES_DOCS_DIR replaces docs/releases.
set -euo pipefail

HARD_LIMIT=125000
TARGET="${RELNOTES_TARGET:-100000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCS_DIR="${RELNOTES_DOCS_DIR:-$HERE/../../docs/releases}"

die() { echo "release-notes.sh: $*" >&2; exit 1; }

if [ "${1:-}" = "--previous-tag" ]; then
    [ $# -eq 2 ] || die "usage: release-notes.sh --previous-tag <tag> < tag-list"
    base="${2%%-rc.*}"
    { cat; echo "$base"; } | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -uV |
        awk -v b="$base" '$0 == b { print prev; exit } { prev = $0 }'
    exit 0
fi

[ $# -eq 3 ] || die "usage: release-notes.sh <tag> <previous-tag> <owner/repo>"
TAG="$1"
PREV="$2"
REPO="$3"
command -v perl >/dev/null || die "perl is required (character-accurate counting)"

if [ -n "$PREV" ]; then
    COMPARE="https://github.com/$REPO/compare/$PREV...$TAG"
else
    COMPARE="https://github.com/$REPO/commits/$TAG"
fi

chars() { perl -CSD -0777 -ne 'print length($_)' <"$1"; }

case "$TAG" in
*-rc.*)
    base="${TAG%%-rc.*}"
    printf 'Release candidate for %s. Not for production use. Release notes are published with the final tag.\n' "$base"
    if [ -n "$PREV" ]; then printf '\nChanges since %s: %s\n' "$PREV" "$COMPARE"; fi
    exit 0
    ;;
esac

OUT="$(mktemp)"
NOTICE="$(mktemp)"
trap 'rm -f "$OUT" "$OUT.cut" "$NOTICE" "$NOTICE.fp"' EXIT

# ADR-067 decision 1 and the "Pre-1.0" row: every pre-1.0 release states that it is a development tag
# and declares no support period. Empty file for v1.0.0 and later.
case "$TAG" in
v0.*)
    cat >"$NOTICE" <<NOTICE_EOF
> **Pre-1.0 release (ADR-067).** No support period is declared for $TAG: it is a development tag, not a
> designated release, and carries no Declaration of Conformity, no CE marking and no signed update bundle.
> Fixes ship in the next release; they are not backported. See [SUPPORT.md](https://github.com/$REPO/blob/$TAG/SUPPORT.md).

NOTICE_EOF
    ;;
esac
# TRUST-FP-RELEASE-1: the trust key fingerprints go into the body of a final release, read from the same
# reference file `make release` compares the embedded keys with (TRUST_FINGERPRINTS_REF), never retyped.
# They follow the notice, so they count against the length limits and the footer stays the last line.
# No reference: the block is left out and the skip is logged; TRUST_FINGERPRINTS_REQUIRED=1 makes that an
# error, as it does for `make release`. A malformed reference is always an error.
if [ -n "${TRUST_FINGERPRINTS_REF:-}" ]; then
    echo "release-notes.sh: adding the trust key fingerprints of $TRUST_FINGERPRINTS_REF to the notes of $TAG" >&2
    sh "$HERE/trust-fingerprints.sh" notes-ref "$TRUST_FINGERPRINTS_REF" >"$NOTICE.fp" ||
        die "cannot build the trust key fingerprint block from $TRUST_FINGERPRINTS_REF (above)"
    { cat "$NOTICE.fp"; echo; } >>"$NOTICE"
elif [ "${TRUST_FINGERPRINTS_REQUIRED:-}" = 1 ]; then
    die "TRUST_FINGERPRINTS_REQUIRED=1 but TRUST_FINGERPRINTS_REF is not set: the release notes cannot carry the trust key fingerprints"
else
    echo "release-notes.sh: no TRUST_FINGERPRINTS_REF: the notes of $TAG carry no trust key fingerprint block" >&2
fi
NOTICE_LEN="$(chars "$NOTICE")"
NOTICE_LEN="${NOTICE_LEN:-0}" # perl prints nothing for an empty file

if [ -f "$DOCS_DIR/$TAG.md" ]; then
    cat "$NOTICE" "$DOCS_DIR/$TAG.md" >"$OUT"
    n="$(chars "$OUT")"
    [ "$n" -lt "$HARD_LIMIT" ] || die "$DOCS_DIR/$TAG.md with the pre-1.0 notice is $n characters; GitHub allows at most $HARD_LIMIT"
    cat "$OUT"
    exit 0
fi

if [ -n "${RELNOTES_GENERATED_FILE:-}" ]; then
    cp "$RELNOTES_GENERATED_FILE" "$OUT"
else
    args=(-f "tag_name=$TAG")
    if [ -n "$PREV" ]; then args+=(-f "previous_tag_name=$PREV"); fi
    gh api "repos/$REPO/releases/generate-notes" "${args[@]}" --jq .body >"$OUT" ||
        die "gh api generate-notes failed for $TAG"
fi
[ -s "$OUT" ] || die "generated notes for $TAG are empty"

FOOTER="Full list: $COMPARE"
TARGET=$((TARGET - NOTICE_LEN))
n="$(chars "$OUT")"
if [ "$n" -lt "$TARGET" ]; then
    cat "$NOTICE" "$OUT"
    exit 0
fi

# Too long: keep whole lines while body + blank line + footer fits under the target.
perl -CSD -e '
    my ($target, $footer) = @ARGV;
    my $budget = $target - length($footer) - 2;    # "\n\n" before the footer
    local $/ = "\n";
    my ($out, $len) = ("", 0);
    while (my $line = <STDIN>) {
        last if $len + length($line) > $budget;
        $out .= $line; $len += length($line);
    }
    $out =~ s/\s+\z//;
    print "$out\n\n$footer\n";
' "$TARGET" "$FOOTER" <"$OUT" >"$OUT.cut"
mv "$OUT.cut" "$OUT"
n="$(chars "$OUT")"
[ "$((n + NOTICE_LEN))" -lt "$HARD_LIMIT" ] || die "body is still $n characters after cutting"
cat "$NOTICE" "$OUT"
