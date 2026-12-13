#!/usr/bin/env bash
# bump-pins-selftest.sh: prove scripts/release/bump-pins.sh against a COPY of the real install docs.
#
# Red/green: in a temp tree holding the real pin files, `check-docs-version.sh v9.9.9` must FAIL
# before the script runs and PASS after it. The script must also change nothing but pin lines,
# be idempotent, refuse a tag that is not vMAJOR.MINOR.PATCH without touching a file, honour
# docs-version-exceptions.txt, and keep the "v" prefix and the "-airgap" image suffix.
# The tree under test is the repo this script lives in, copied; the real tree is never written.
# The target version is v9.9.9 (not the next release) so the test stays valid after the pins move.
#
# Usage: scripts/release/bump-pins-selftest.sh
# Exit: 0 all assertions passed | 1 a failed assertion
# Needs bash, perl, grep, diff, cp. Read-only on the repo.

set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
BUMP="${BUMP_PINS_UNDER_TEST:-$HERE/bump-pins.sh}" # override only to watch the test fail on a broken copy
CHECK="$HERE/check-docs-version.sh"
W=$(mktemp -d "${TMPDIR:-/tmp}/bump-pins-selftest.XXXXXX") || { echo "mktemp failed" >&2; exit 1; }
trap 'rm -rf "$W"' EXIT
OUT="$W/out.txt"
OK=0
BAD=0

expect() { # NAME WANT-EXIT GOT-EXIT [REGEX-IN-OUT]
  if [ "$2" = "$3" ] && { [ -z "${4-}" ] || grep -Eq "$4" "$OUT"; }; then
    OK=$((OK + 1))
  else
    BAD=$((BAD + 1))
    printf 'MISMATCH %s: exit %s (want %s)%s\n' "$1" "$3" "$2" "${4:+, wanted /$4/ in:}" >&2
    sed 's/^/    /' "$OUT" >&2
  fi
}
assert() { # NAME CONDITION-EXIT [DETAIL]
  if [ "$2" -eq 0 ]; then OK=$((OK + 1)); else BAD=$((BAD + 1)); printf 'MISMATCH %s %s\n' "$1" "${3-}" >&2; fi
}

# The files check-docs-version.sh looks at, copied from the real tree.
mktree() { # DIR
  local f
  mkdir -p "$1"
  for f in README.md QUICK_START.md INSTALL-WITH-AI.md docs/SELF_HOSTING.md docs/operations/quickstart-60s.md \
    $(cd "$REPO" && ls docker-compose*.yml) \
    $(cd "$REPO" && find deploy -name 'docker-compose*.yml' -not -path '*/testdata/*'); do
    [ -f "$REPO/$f" ] || continue
    mkdir -p "$1/$(dirname "$f")"
    cp "$REPO/$f" "$1/$f"
  done
  mkdir -p "$1/scripts/release"
  cp "$REPO/scripts/release/docs-version-exceptions.txt" "$1/scripts/release/"
}
sums() { (cd "$1" && find . -type f | sort | while read -r f; do cksum "$f"; done); }

# --- baseline: whatever the real tree pins today, move it to a known old version first
T="$W/tree"
mktree "$T"
bash "$BUMP" --root "$T" v9.9.8 >"$OUT" 2>&1; rc=$?
expect "baseline: real pins move to v9.9.8" 0 $rc 'now review'
cp -R "$T" "$W/before"

# --- RED: the checker fails on the unbumped tree, and says which lines
bash "$CHECK" --root "$T" v9.9.9 >"$OUT" 2>&1; rc=$?
expect "RED: check-docs-version.sh v9.9.9 fails before bump" 1 $rc '^FAIL  .*pins 9\.9\.8, release is 9\.9\.9'
grep -E '^FAIL  [^ ]+:[0-9]+ pins' "$OUT" | sed -E 's/^FAIL  ([^ ]+:[0-9]+) .*/\1/' | sort -u >"$W/stale.txt"
n_stale=$(wc -l <"$W/stale.txt" | tr -d ' ')
if [ "$n_stale" -ge 8 ]; then ok_stale=0; else ok_stale=1; fi
assert "RED: the checker names at least 8 stale pin lines (found $n_stale)" $ok_stale

# --- GREEN: the script fixes exactly those lines
bash "$BUMP" --root "$T" v9.9.9 >"$OUT" 2>&1; rc=$?
expect "GREEN: bump-pins.sh v9.9.9 exits 0" 0 $rc 'verifying with check-docs-version.sh'
bash "$CHECK" --root "$T" v9.9.9 >"$OUT" 2>&1; rc=$?
expect "GREEN: check-docs-version.sh v9.9.9 passes after bump" 0 $rc '0 mismatch'

# --- nothing but the pin lines changed
: >"$W/changed.txt"
for f in $(cd "$W/before" && find . -type f -not -path './scripts/*' | sort); do
  # line-by-line compare (bump-pins.sh never adds or removes lines)
  perl -e 'my ($a, $b) = @ARGV; open A, "<", $a or die; open B, "<", $b or die; my ($n, $f) = (0, $ARGV[2]);
    while (defined(my $x = <A>)) { my $y = <B>; $n++; print "$f:$n\n" if $x ne $y }' "$W/before/$f" "$T/$f" "${f#./}" >>"$W/changed.txt"
done
sort -u "$W/changed.txt" >"$W/changed.sorted.txt"
diff "$W/stale.txt" "$W/changed.sorted.txt" >"$OUT" 2>&1; rc=$?
expect "changed lines are exactly the lines the checker reported stale" 0 $rc
# (prose mentions of an old version in those files, e.g. "checked in v0.97.0", are covered by the
# line-set equality above: they are not stale pins, so any edit to them would add a line to the diff)

# --- idempotent
sums "$T" >"$W/sum1.txt"
bash "$BUMP" --root "$T" v9.9.9 >"$OUT" 2>&1; rc=$?
expect "idempotent: second run exits 0 and says nothing changed" 0 $rc 'all already at 9\.9\.9: nothing changed'
sums "$T" >"$W/sum2.txt"
diff "$W/sum1.txt" "$W/sum2.txt" >/dev/null; assert "idempotent: second run leaves every file byte-identical" $?

# --- refuses a malformed tag, touches nothing
sums "$T" >"$W/sum3.txt"
for bad in 9.9.10 v9.9 v9.9.9.1 v9.9.9-rc1 V9.9.9 vx.y.z ""; do
  bash "$BUMP" --root "$T" "$bad" >"$OUT" 2>&1; rc=$?
  expect "refuses tag '$bad'" 3 $rc
done
bash "$BUMP" --root "$T" >"$OUT" 2>&1; rc=$?
expect "refuses a missing tag" 3 $rc
bash "$BUMP" --root "$T" v9.9.10 v9.9.11 >"$OUT" 2>&1; rc=$?
expect "refuses two tags" 3 $rc
sums "$T" >"$W/sum4.txt"
diff "$W/sum3.txt" "$W/sum4.txt" >/dev/null; assert "refused runs leave every file byte-identical" $?

# --- exception honoured, v prefix and -airgap kept (synthetic tree: shapes the real docs may not contain today)
S="$W/syn"
mkdir -p "$S/scripts/release" "$S/docs"
cat >"$S/docker-compose.yml" <<'EOF'
services:
  a:
    image: ghcr.io/keyorixhq/keyorix-server:1.2.3 # pin
  b:
    image: ghcr.io/keyorixhq/keyorix-server:1.2.3-airgap
  c:
    image: ghcr.io/keyorixhq/keyorix-web:1.2.3 # old image kept on purpose
EOF
cat >"$S/QUICK_START.md" <<'EOF'
V=v1.2.3   # the release you want
This was added in v1.2.3 and v1.0.0 (prose, not a pin).
helm install k oci://ghcr.io/keyorixhq/charts/keyorix --version 1.2.3
curl -L https://github.com/keyorixhq/keyorix/releases/download/v1.2.3/keyorix
EOF
printf 'git clone --branch v1.2.3 https://github.com/keyorixhq/keyorix.git\n' >"$S/README.md"
printf 'docker-compose.yml\told image kept on purpose\ton purpose\n' >"$S/scripts/release/docs-version-exceptions.txt"
bash "$BUMP" --root "$S" v1.3.0 >"$OUT" 2>&1; rc=$?
expect "synthetic tree: bump to v1.3.0 exits 0" 0 $rc 'NOTE  docker-compose.yml:7 pins 1\.2\.3 .*allowed'
grep -qF 'keyorix-server:1.3.0 # pin' "$S/docker-compose.yml"; assert "image tag moved, no v added" $?
grep -qF 'keyorix-server:1.3.0-airgap' "$S/docker-compose.yml"; assert "-airgap suffix kept" $?
grep -qF 'keyorix-web:1.2.3 # old image kept on purpose' "$S/docker-compose.yml"; assert "excepted line untouched" $?
grep -qF 'V=v1.3.0   # the release you want' "$S/QUICK_START.md"; assert "V= keeps its v prefix" $?
grep -qF 'This was added in v1.2.3 and v1.0.0 (prose, not a pin).' "$S/QUICK_START.md"; assert "prose mention untouched" $?
grep -qF -- '--version 1.3.0' "$S/QUICK_START.md"; assert "helm --version moved, no v added" $?
grep -qF 'releases/download/v1.3.0/keyorix' "$S/QUICK_START.md"; assert "download URL moved" $?
grep -qF 'git clone --branch v1.3.0 ' "$S/README.md"; assert "git clone --branch moved" $?

printf 'bump-pins-selftest: %d assertions passed, %d failed\n' "$OK" "$BAD"
[ "$BAD" -eq 0 ]
