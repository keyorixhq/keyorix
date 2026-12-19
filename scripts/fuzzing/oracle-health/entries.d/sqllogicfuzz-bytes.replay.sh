#!/usr/bin/env bash
# Writes the replay corpus of the sqllogicfuzz TLP and NoREC entries into $1
# (internal/storage/sqllogicfuzz's testdata/fuzz/<target>). Both targets take one
# []byte that drives the row and predicate generators. The committed seeds never
# produce a predicate that evaluates to NULL, so a plant in the NULL handling of the
# oracle is invisible to them. This writes 120 deterministic pseudo-random inputs
# (awk srand(n), 96 bytes each: the same bytes on every run, so a verdict never
# flips between nightlies). Runs from the repo root of the copy.
set -eu
dest=$1
n=0
while [ "$n" -lt 120 ]; do
	n=$((n + 1))
	awk -v seed="$n" 'BEGIN {
		srand(seed)
		printf "go test fuzz v1\n[]byte(\""
		for (i = 0; i < 96; i++) printf "\\x%02x", int(rand() * 256)
		printf "\")\n"
	}' >"$dest/orh-bytes-$n"
done
echo "replay: wrote $n inputs to $dest" >&2
