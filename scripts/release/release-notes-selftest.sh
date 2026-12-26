#!/usr/bin/env bash
# scripts/release/release-notes-selftest.sh -- self-test of release-notes.sh (REL-NOTES-LIMIT-1).
#
# No network, no gh: the generated body comes from RELNOTES_GENERATED_FILE, the notes file from a
# fixture RELNOTES_DOCS_DIR. Red AND green:
#   1. a 300000-character generated body (multi-byte text included) is cut below the limit, ends with
#      the "Full list:" compare link and is cut at a line boundary;
#   2. a short generated body passes unchanged;
#   3. an rc tag gets the fixed body plus the compare link, and ignores a notes file;
#   4. a notes file wins over the generated body; one of 125000+ characters fails;
#   5. an empty generated body fails; no previous tag falls back to a commits link;
#   7. a final tag below v1.0.0 starts with the ADR-067 pre-1.0 notice (generated body, notes file, cut body
#      still under the limit); v1.0.0 and an rc tag do not get it;
#   6. --previous-tag picks the newest final tag below the version, for final and rc tags;
#   8. the trust key fingerprint block (TRUST-FP-RELEASE-1): its lines equal the data lines of the
#      reference file named by TRUST_FINGERPRINTS_REF and follow that file, it survives the length cut,
#      an rc body is unchanged, no reference omits it (logged), TRUST_FINGERPRINTS_REQUIRED=1 or an
#      unusable reference fails without a body.
#
# Usage: scripts/release/release-notes-selftest.sh   (exit 0 = all cases green)
# No `set -e`: a failing assertion must be counted by check(), not abort the run.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NOTES="${RELNOTES_SH:-$HERE/release-notes.sh}" # RELNOTES_SH: run the cases against another copy (red proof on main)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILS=0
check() { # <name> <exit-status-of-the-case> (0 = pass)
    if [ "$2" -eq 0 ]; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}
assert() { # <name> <command...>
    local name="$1" st=0
    shift
    "$@" || st=$?
    check "$name" "$st"
}
nchars() { perl -CSD -0777 -ne 'print length($_)' <"$1"; }

REPO=acme/widgets
PREV=v0.96.3
TAG=v0.97.0
LINK="https://github.com/$REPO/compare/$PREV...$TAG"
mkdir -p "$WORK/docs"
export RELNOTES_DOCS_DIR="$WORK/docs"

# --- 1. oversized generated body ---------------------------------------------------------------------
perl -CSD -e 'use utf8; for my $i (1..6000) { printf "* PR %05d: tighten the café handling by \@someone in #%d\n", $i, $i }' >"$WORK/big.md"
[ "$(nchars "$WORK/big.md")" -gt 300000 ] || { echo "FAIL: fixture is not over 300000 characters"; exit 1; }
export RELNOTES_GENERATED_FILE="$WORK/big.md"
rc=0
"$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out1.md" || rc=$?
check "oversized body: exit 0" "$rc"
assert "oversized body: under 100000 characters" [ "$(nchars "$WORK/out1.md")" -lt 100000 ]
assert "oversized body: ends with the compare link" [ "$(tail -n 1 "$WORK/out1.md")" = "Full list: $LINK" ]
# every line before the footer is a whole generated line (cut at a line boundary)
perl -CSD -ne 'use utf8; push @l, $_; END { exit 1 if @l < 10; splice @l, -2; for (@l) { next if /^>/ || /^\s*$/; exit 1 unless /^\* PR \d{5}: tighten the café handling by \@someone in #\d+$/ } }' "$WORK/out1.md"
check "oversized body: cut at a line boundary" $?

# --- 2. short generated body unchanged ---------------------------------------------------------------
printf '## What'"'"'s Changed\n* one by @a in #1\n' >"$WORK/short.md"
export RELNOTES_GENERATED_FILE="$WORK/short.md"
"$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out2.md"
tail -n 2 "$WORK/out2.md" | cmp -s - "$WORK/short.md"; check "short body passes unchanged (after the pre-1.0 notice)" $?
"$NOTES" v1.0.0 "$PREV" "$REPO" >"$WORK/out2b.md"
cmp -s "$WORK/short.md" "$WORK/out2b.md"; check "v1.0.0: short body passes unchanged, no pre-1.0 notice" $?

# --- 3. rc tag ---------------------------------------------------------------------------------------
printf 'notes file that an rc must ignore\n' >"$WORK/docs/v0.97.0-rc.1.md"
"$NOTES" v0.97.0-rc.1 "$PREV" "$REPO" >"$WORK/out3.md"
grep -qF "Release candidate for v0.97.0. Not for production use. Release notes are published with the final tag." "$WORK/out3.md"
check "rc tag: fixed body" $?
grep -qF "https://github.com/$REPO/compare/$PREV...v0.97.0-rc.1" "$WORK/out3.md"; check "rc tag: compare link" $?
! grep -q "must ignore" "$WORK/out3.md"; check "rc tag: ignores a notes file" $?
assert "rc tag: short" [ "$(nchars "$WORK/out3.md")" -lt 1000 ]

# --- 4. notes file wins ------------------------------------------------------------------------------
printf '# v0.97.0\nhand-written\n' >"$WORK/docs/$TAG.md"
export RELNOTES_GENERATED_FILE="$WORK/big.md"
"$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out4.md"
tail -n 2 "$WORK/out4.md" | cmp -s - "$WORK/docs/$TAG.md"; check "notes file wins over a generated body" $?
perl -e 'print "x" x 125000, "\n"' >"$WORK/docs/$TAG.md"
rc=0
"$NOTES" "$TAG" "$PREV" "$REPO" >/dev/null 2>"$WORK/err4.txt" || rc=$?
assert "notes file of 125000+ characters fails" [ "$rc" -ne 0 ]
rm "$WORK/docs/$TAG.md"

# --- 7. pre-1.0 notice (ADR-067) --------------------------------------------------------------------
export RELNOTES_GENERATED_FILE="$WORK/short.md"
"$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out7.md"
head -n 1 "$WORK/out7.md" | grep -qF "Pre-1.0 release (ADR-067)"; check "pre-1.0 notice is the first line of a v0.x final body" $?
grep -qF "No support period is declared for $TAG" "$WORK/out7.md"; check "pre-1.0 notice names the tag and the missing support period" $?
grep -qF "https://github.com/$REPO/blob/$TAG/SUPPORT.md" "$WORK/out7.md"; check "pre-1.0 notice links SUPPORT.md at the tag" $?
printf '# v0.97.0\nhand-written\n' >"$WORK/docs/$TAG.md"
"$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out7b.md"
head -n 1 "$WORK/out7b.md" | grep -qF "Pre-1.0 release (ADR-067)"; check "pre-1.0 notice also leads a hand-written notes file" $?
perl -e 'print "x" x 124900, "\n"' >"$WORK/docs/$TAG.md"
rc=0
"$NOTES" "$TAG" "$PREV" "$REPO" >/dev/null 2>&1 || rc=$?
assert "a notes file that only fits without the notice fails (the notice counts)" [ "$rc" -ne 0 ]
rm "$WORK/docs/$TAG.md"
export RELNOTES_GENERATED_FILE="$WORK/big.md"
"$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out7c.md"
head -n 1 "$WORK/out7c.md" | grep -qF "Pre-1.0 release (ADR-067)"; check "pre-1.0 notice leads a cut body" $?
assert "cut body with the notice is still under 100000 characters" [ "$(nchars "$WORK/out7c.md")" -lt 100000 ]
assert "cut body still ends with the compare link" [ "$(tail -n 1 "$WORK/out7c.md")" = "Full list: $LINK" ]
"$NOTES" v1.0.0 "$PREV" "$REPO" >"$WORK/out7d.md"
! grep -q "Pre-1.0" "$WORK/out7d.md"; check "v1.0.0 carries no pre-1.0 notice" $?
! grep -q "Pre-1.0" "$WORK/out3.md"; check "rc tag carries no pre-1.0 notice (it says not for production use)" $?

# --- 5. failure and fallback -------------------------------------------------------------------------
: >"$WORK/empty.md"
export RELNOTES_GENERATED_FILE="$WORK/empty.md"
rc=0
"$NOTES" "$TAG" "$PREV" "$REPO" >/dev/null 2>&1 || rc=$?
assert "empty generated body fails" [ "$rc" -ne 0 ]
export RELNOTES_GENERATED_FILE="$WORK/big.md"
"$NOTES" "$TAG" "" "$REPO" >"$WORK/out5.md"
assert "no previous tag: commits link" [ "$(tail -n 1 "$WORK/out5.md")" = "Full list: https://github.com/$REPO/commits/$TAG" ]

# --- 6. --previous-tag -------------------------------------------------------------------------------
printf '%s\n' v0.9.9 v0.96.3 v0.96.10 v0.97.0-rc.1 v0.97.0 v0.96.4-rc.1 v1.0.0 >"$WORK/tags.txt"
assert "previous tag of a final (numeric order)" [ "$("$NOTES" --previous-tag v0.97.0 <"$WORK/tags.txt")" = v0.96.10 ]
assert "previous tag of an rc skips rc tags and its own final" [ "$("$NOTES" --previous-tag v0.97.0-rc.1 <"$WORK/tags.txt")" = v0.96.10 ]
assert "previous tag of the oldest is empty" [ -z "$("$NOTES" --previous-tag v0.9.9 <"$WORK/tags.txt")" ]

# --- 8. trust key fingerprint block (TRUST-FP-RELEASE-1) --------------------------------------------
# The block comes from the reference file, never from text in this script: the fixture reference has
# comments, blank lines and CRLF line ends, the expected block lines are the data lines of the SAME file
# normalised here, and a second reference with other fingerprints proves the block follows the file.
FP_UPD=$(printf 'a%.0s' $(seq 1 64))
FP_LIC=$(printf 'b%.0s' $(seq 1 64))
FP_UPD2=$(printf 'c%.0s' $(seq 1 64))
printf '# key ceremony record\r\nupdate upd-2026 %s  # active\r\n\r\nlicense lic-2026 %s\r\n' "$FP_UPD" "$FP_LIC" >"$WORK/ref.txt"
printf '# other ceremony\nupdate upd-2027 %s\nlicense lic-2026 %s\n' "$FP_UPD2" "$FP_LIC" >"$WORK/ref2.txt"
printf '# kept as a hostile fixture: not three fields\nupdate upd-2026\n' >"$WORK/ref-bad.txt"
printf 'update upd-2026 %s\n' "${FP_UPD%?}" >"$WORK/ref-short.txt"
# block_lines FILE: the lines inside the code fence of the fingerprint block, "#" header line dropped
block_lines() { awk '/^```$/ { f = !f; next } f && !/^#/' "$1"; }
# ref_lines FILE: the data lines of a reference file, normalised the way trust-fingerprints.sh reads it
ref_lines() { sed -e 's/\r$//' -e 's/#.*//' -e 's/^[ \t]*//' -e 's/[ \t]*$//' "$1" | awk 'NF { print $1, $2, $3 }'; }

export RELNOTES_GENERATED_FILE="$WORK/short.md"
rm -f "$WORK/docs/$TAG.md"
rc=0
TRUST_FINGERPRINTS_REF="$WORK/ref.txt" "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8.md" 2>"$WORK/err8.txt" || rc=$?
check "fingerprint block: exit 0 with a reference" "$rc"
grep -qF "### Release trust keys" "$WORK/out8.md"; check "fingerprint block: heading present" $?
block_lines "$WORK/out8.md" >"$WORK/got8.txt"
ref_lines "$WORK/ref.txt" >"$WORK/want8.txt"
[ -s "$WORK/want8.txt" ] && cmp -s "$WORK/got8.txt" "$WORK/want8.txt"; check "fingerprint block: lines are exactly the data lines of the reference" $?
grep -qF "update upd-2026 $FP_UPD" "$WORK/out8.md" && grep -qF "license lic-2026 $FP_LIC" "$WORK/out8.md"
check "fingerprint block: update-key and licence-key fingerprints both listed" $?
grep -qF "Pre-1.0 release (ADR-067)" <<<"$(head -n 1 "$WORK/out8.md")"; check "fingerprint block: pre-1.0 notice still first" $?
tail -n 2 "$WORK/out8.md" | cmp -s - "$WORK/short.md"; check "fingerprint block: generated body follows it unchanged" $?
! grep -q "$(printf '\r')" "$WORK/out8.md"; check "fingerprint block: no CR from the reference reaches the body" $?
grep -qF "adding the trust key fingerprints" "$WORK/err8.txt"; check "fingerprint block: says on stderr that it was added" $?
# the block follows the file: another reference gives another block, and the first one's key is gone
TRUST_FINGERPRINTS_REF="$WORK/ref2.txt" "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8b.md" 2>/dev/null
block_lines "$WORK/out8b.md" >"$WORK/got8b.txt"
ref_lines "$WORK/ref2.txt" | cmp -s - "$WORK/got8b.txt"; check "fingerprint block: another reference gives its own lines" $?
! grep -qF "$FP_UPD" "$WORK/out8b.md"; check "fingerprint block: nothing of the first reference is left (no retyped text)" $?
# length limits and footer with a block: cut body still ends with the compare link, under the target
export RELNOTES_GENERATED_FILE="$WORK/big.md"
TRUST_FINGERPRINTS_REF="$WORK/ref.txt" "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8c.md" 2>/dev/null
assert "fingerprint block: cut body is under 100000 characters" [ "$(nchars "$WORK/out8c.md")" -lt 100000 ]
assert "fingerprint block: cut body still ends with the compare link" [ "$(tail -n 1 "$WORK/out8c.md")" = "Full list: $LINK" ]
block_lines "$WORK/out8c.md" | cmp -s - "$WORK/want8.txt"; check "fingerprint block: kept whole in a cut body" $?
# a final without the pre-1.0 notice, and a hand-written notes file
export RELNOTES_GENERATED_FILE="$WORK/short.md"
TRUST_FINGERPRINTS_REF="$WORK/ref.txt" "$NOTES" v1.0.0 "$PREV" "$REPO" >"$WORK/out8d.md" 2>/dev/null
grep -qF "### Release trust keys" <<<"$(head -n 1 "$WORK/out8d.md")"; check "fingerprint block: v1.0.0 body starts with the block" $?
block_lines "$WORK/out8d.md" | cmp -s - "$WORK/want8.txt"; check "fingerprint block: v1.0.0 lines equal the reference" $?
printf '# v0.97.0\nhand-written\n' >"$WORK/docs/$TAG.md"
TRUST_FINGERPRINTS_REF="$WORK/ref.txt" "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8e.md" 2>/dev/null
block_lines "$WORK/out8e.md" | cmp -s - "$WORK/want8.txt"; check "fingerprint block: also added to a hand-written notes file body" $?
tail -n 2 "$WORK/out8e.md" | cmp -s - "$WORK/docs/$TAG.md"; check "fingerprint block: notes file text follows the block unchanged" $?
rm "$WORK/docs/$TAG.md"
# an rc body is the fixed short text, with or without a reference
TRUST_FINGERPRINTS_REF="$WORK/ref.txt" "$NOTES" v0.97.0-rc.1 "$PREV" "$REPO" >"$WORK/out8f.md" 2>/dev/null
cmp -s "$WORK/out3.md" "$WORK/out8f.md"; check "fingerprint block: an rc body is unchanged" $?
# no reference: no block, exit 0, the skip is logged; required: an error
rc=0
env -u TRUST_FINGERPRINTS_REF "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8g.md" 2>"$WORK/err8g.txt" || rc=$?
check "fingerprint block: no reference is not an error by default" "$rc"
! grep -q "Release trust keys" "$WORK/out8g.md"; check "fingerprint block: no reference, no block" $?
grep -qF "no TRUST_FINGERPRINTS_REF" "$WORK/err8g.txt"; check "fingerprint block: the skip is logged on stderr" $?
rc=0
env -u TRUST_FINGERPRINTS_REF TRUST_FINGERPRINTS_REQUIRED=1 "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8h.md" 2>"$WORK/err8h.txt" || rc=$?
assert "fingerprint block: TRUST_FINGERPRINTS_REQUIRED=1 without a reference fails" [ "$rc" -ne 0 ]
assert "fingerprint block: ... and prints no body" [ ! -s "$WORK/out8h.md" ]
# a reference that cannot be read or is malformed never yields a body (fail closed, nothing published)
for bad in "$WORK/missing.txt" "$WORK/ref-bad.txt" "$WORK/ref-short.txt" "$WORK/empty.md"; do
    rc=0
    TRUST_FINGERPRINTS_REF="$bad" "$NOTES" "$TAG" "$PREV" "$REPO" >"$WORK/out8i.md" 2>"$WORK/err8i.txt" || rc=$?
    assert "fingerprint block: unusable reference $(basename "$bad") fails" [ "$rc" -ne 0 ]
    assert "fingerprint block: unusable reference $(basename "$bad") prints no body" [ ! -s "$WORK/out8i.md" ]
done

if [ "$FAILS" -ne 0 ]; then echo "release-notes-selftest: $FAILS case(s) FAILED"; exit 1; fi
echo "release-notes-selftest: all cases PASS"
