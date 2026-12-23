#!/usr/bin/env bash
# Runs the amd64 side of the cross-architecture differential on a linux/amd64 host (pve01
# or a Scaleway server) and packs the digests for the comparison on the arm64 Mac.
# See docs/fuzzing/arch-diff.md.
#
#   git clone https://github.com/keyorixhq/keyorix && cd keyorix
#   git checkout <commit-printed-by-the-arm64-run>
#   scripts/fuzzing/archdiff-amd64.sh [out-dir]          # default: ./archdiff-amd64
#
# Writes <out-dir>/<target>/<seed-sha256>.digest (no seed bytes) and <out-dir>.tgz. Needs
# git and a Go toolchain of the version go.mod asks for (GOTOOLCHAIN=auto fetches it). The
# comparison is only meaningful at the same commit and Go version as the arm64 run; the
# compare step warns when they differ.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
OUT=${1:-$ROOT/archdiff-amd64}

case "$(go env GOARCH)" in
  amd64) ;;
  *) echo "archdiff-amd64: GOARCH is $(go env GOARCH), not amd64; nothing architecture-related would differ" >&2; exit 2 ;;
esac
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "archdiff-amd64: working tree is not clean; digests would not match the recorded commit" >&2
  exit 2
fi

rm -rf "$OUT"
scripts/fuzz/oracle-retrofit.sh --digest "$OUT"
tar -C "$(dirname "$OUT")" -czf "$OUT.tgz" "$(basename "$OUT")"
echo "archdiff-amd64: commit $(git rev-parse HEAD) go $(go env GOVERSION) -> $OUT.tgz"
echo "archdiff-amd64: copy it to the Mac, unpack, then run:"
echo "  scripts/fuzzing/archdiff-compare.sh <arm64-dir> <unpacked-dir>"
