#!/usr/bin/env bash
# Writes the replay corpus of the FuzzCrossReplicaOps entries into $1
# (internal/core's testdata/fuzz/FuzzCrossReplicaOps). The committed seeds drive
# only a few of the 15 op kinds (no session, PAT, machine-token, suspend or lease
# revoke is followed by a check on the same goroutine), so a plant in one of those
# writes is invisible to them. This writes deterministic programs, one per op
# family: byte 0 picks two goroutines, then (kind, replica, misc) triples, a write
# on goroutine 0 followed by checks that alternate between the replicas, and the
# checks on goroutine 0 start after the write returned. Kinds: 0 grant role,
# 1 revoke role, 2 rotate secret, 3/4 session revoke/check, 5/6 PAT, 7/8
# machine token, 9/10 suspend, 11/12 lease, 13/14 config-name race. No random
# bytes: the same files on every run. Runs from the repo root of the copy.
set -eu
dest=$1
n=0
emit() { # bytes...
	n=$((n + 1))
	{
		printf 'go test fuzz v1\n[]byte("'
		for b in "$@"; do printf '\\x%02x' "$b"; done
		printf '")\n'
	} >"$dest/orh-ops-$n"
}
for k in 3 5 7 9 11; do
	c=$((k + 1))
	emit 0 "$k" 0 0 "$c" 1 0 "$c" 0 0 "$c" 1 0 "$c" 0 0 "$c" 1 0
	emit 0 "$k" 1 0 "$c" 0 0 "$c" 1 0 "$c" 0 0 "$c" 1 0 "$c" 0 0
done
emit 0 0 0 0 1 1 0 0 0 0 1 0 0 0 1 0 1 1 0
emit 0 0 1 0 1 0 0 0 1 0 1 1 0 0 0 0
emit 0 2 0 0 2 1 0 2 0 0 2 1 0 2 0 0 2 1 0
emit 0 13 0 0 14 1 0 13 1 0 14 0 0 13 0 0 13 1 0
echo "replay: wrote $n inputs to $dest" >&2
