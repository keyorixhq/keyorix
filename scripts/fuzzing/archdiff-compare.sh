#!/usr/bin/env bash
# Compares two digest directories written by `scripts/fuzz/oracle-retrofit.sh --digest`
# (or `archdiff digest`) on different architectures. See docs/fuzzing/arch-diff.md.
#   scripts/fuzzing/archdiff-compare.sh [-strict] <dir-A> <dir-B>
# Prints per target: seeds compared, equal, different, missing on one side, then the
# differing seeds by target and seed sha256 only. Exit 0 all equal, 1 differences or
# missing seeds (with -strict also a context warning), 2 usage or read error.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
BIN=${TMPDIR:-$ROOT/.scratch}/archdiff-compare.bin
mkdir -p "$(dirname "$BIN")"
go -C "$ROOT" build -o "$BIN" ./internal/fuzzutil/archdiff/cmd/archdiff
exec "$BIN" compare "$@"
