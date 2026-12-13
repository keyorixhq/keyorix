#!/usr/bin/env bash
# bump-pins.sh vX.Y.Z: move every install-doc version pin to vX.Y.Z (release PR, checklist section 1).
#
# Rewrites exactly the pins scripts/release/check-docs-version.sh checks and nothing else: the same
# files, the same PIN_RE shapes (image tag, release download URL, V=/VERSION= variable, helm
# --version, git clone --branch, values tag:), and only the version number inside the match. A version
# that appears only in prose ("added in v0.96.1") is not a pin and is left alone, as is a line that
# scripts/release/docs-version-exceptions.txt allows. The leading "v", the "-airgap" image suffix and
# the rest of the line are kept. After rewriting it runs check-docs-version.sh and fails if any pin
# still differs, so a pin shape the checker learns and this script does not is caught here.
#
# Portable: perl only, no `sed -i` (BSD and GNU differ), no bash 4 features (macOS ships bash 3.2).
# Idempotent: a second run with the same TAG changes nothing and says so.
#
# Usage: scripts/release/bump-pins.sh [--root DIR] [--exceptions FILE] vX.Y.Z
# Exit: 0 pins at TAG (changed or already there) | 1 a pin still differs after the rewrite | 3 usage error
# TAG must be vMAJOR.MINOR.PATCH exactly (no prerelease suffix, no missing "v").

set -eu

SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SELF_DIR/../.." && pwd)
EXC=""
TAG=""

usage() {
  sed -n '2,/^set -eu/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' >&2
  exit 3
}

while [ $# -gt 0 ]; do
  case $1 in
    --root) [ $# -ge 2 ] || usage; ROOT=$2; shift 2 ;;
    --exceptions) [ $# -ge 2 ] || usage; EXC=$2; shift 2 ;;
    -h | --help) usage ;;
    -*) echo "bump-pins: unknown option $1" >&2; usage ;;
    *) [ -z "$TAG" ] || { echo "bump-pins: more than one TAG given" >&2; usage; }; TAG=$1; shift ;;
  esac
done
[ -n "$TAG" ] || usage
if ! printf '%s\n' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "bump-pins: TAG must be vMAJOR.MINOR.PATCH, e.g. v0.98.0 (got '$TAG'); nothing changed" >&2
  exit 3
fi
[ -d "$ROOT" ] || { echo "bump-pins: --root $ROOT is not a directory" >&2; exit 3; }
[ -n "$EXC" ] || EXC="$ROOT/scripts/release/docs-version-exceptions.txt"
WANT=${TAG#v}

# Same candidate files as check-docs-version.sh files_of.
files=""
for f in README.md QUICK_START.md INSTALL-WITH-AI.md docs/SELF_HOSTING.md docs/operations/quickstart-60s.md; do
  [ -f "$ROOT/$f" ] && files="$files$f
"
done
files="$files$(cd "$ROOT" && ls docker-compose*.yml 2>/dev/null || true)
$(cd "$ROOT" && find deploy -name 'docker-compose*.yml' -not -path '*/testdata/*' 2>/dev/null | sort || true)
"

printf 'bump-pins: moving install-doc pins under %s to %s\n' "$ROOT" "$WANT"

total=0
changed=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  # perl prints "<pins> <changed>" for the file; PIN_RE below must stay in step with
  # check-docs-version.sh (the final check run catches a drift).
  out=$(cd "$ROOT" && BUMP_WANT="$WANT" BUMP_EXC="$EXC" BUMP_FILE="$f" perl -e '
    use strict; use warnings;
    my ($want, $excfile, $file) = @ENV{qw(BUMP_WANT BUMP_EXC BUMP_FILE)};
    my $ver = qr/[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?/;
    my $pin = qr{
        ghcr\.io/keyorixhq/[A-Za-z0-9._/-]+:v?$ver
      | releases/download/v?$ver
      | (?:^|[^A-Za-z0-9_])(?:KEYORIX_VERSION|VERSION|V)=["\x27]?v?$ver
      | --version[ =]v?$ver
      | (?:--branch|--depth\ 1\ -b|-b)[ =]v?$ver
      | (?:^|[^A-Za-z0-9_])tag:[ ]*["\x27]?v?$ver
    }x;
    my @exc;
    if (open(my $x, "<", $excfile)) {
      while (my $l = <$x>) {
        chomp $l; next if $l eq "" || $l =~ /^#/;
        my ($p, $t) = split /\t/, $l, 3;
        push @exc, [$p, $t] if defined $t;
      }
      close $x;
    }
    open(my $in, "<", $file) or die "cannot read $file: $!\n";
    my @lines = <$in>; close $in;
    my ($pins, $changed) = (0, 0);
    for my $line (@lines) {
      my $excepted = grep { $_->[0] eq $file && index($line, $_->[1]) >= 0 } @exc;
      my $orig = $line;
      $line =~ s{($pin)}{
        my $m = $1; $pins++;
        unless ($excepted) {
          # replace the version number only; keep a trailing -airgap, drop any other suffix
          $m =~ s{($ver)}{ $1 =~ /(-airgap)$/ ? "$want$1" : $want }e;
        }
        $m
      }ge;
      $changed++ if $line ne $orig;
    }
    if ($changed) {
      open(my $o, ">", $file) or die "cannot write $file: $!\n";
      print $o @lines; close $o;
    }
    print "$pins $changed\n";
  ') || { echo "bump-pins: failed on $f" >&2; exit 1; }
  n_pins=${out%% *}
  n_chg=${out##* }
  total=$((total + n_pins))
  if [ "$n_chg" -gt 0 ]; then
    changed=$((changed + n_chg))
    printf 'bump-pins: %s: %d line(s) rewritten\n' "$f" "$n_chg"
  fi
done <<EOF
$files
EOF

if [ "$changed" -eq 0 ]; then
  printf 'bump-pins: %d pin(s) seen, all already at %s: nothing changed\n' "$total" "$WANT"
else
  printf 'bump-pins: %d pin(s) seen, %d line(s) rewritten to %s\n' "$total" "$changed" "$WANT"
fi

printf 'bump-pins: verifying with check-docs-version.sh\n'
if bash "$SELF_DIR/check-docs-version.sh" --root "$ROOT" --exceptions "$EXC" "$TAG"; then
  printf 'bump-pins: OK, now review the git diff (prose mentions of the old version are not pins and were not touched)\n'
else
  echo "bump-pins: check-docs-version.sh still reports pins that differ (above): fix them by hand or teach this script the new pin shape" >&2
  exit 1
fi
