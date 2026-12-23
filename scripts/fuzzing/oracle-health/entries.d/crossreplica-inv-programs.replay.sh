#!/usr/bin/env bash
# Writes the replay corpus of the FuzzCrossReplicaInvariants project-delete
# entries into $1 (internal/core's testdata/fuzz/FuzzCrossReplicaInvariants). The
# committed seeds are one per fixed issue and none of them first creates the
# dependent row (share, ACL, lease) and then deletes the project, so a plant in the
# project-delete cascade is invisible to them. Each program is pairs of
# (kindA, miscA, kindB, miscB): create the dependent row on both replicas, then
# delete the project on both. Kinds: 2 delete project, 6 share secret (user),
# 10 grant secret ACL, 30 issue lease. Fixed bytes, no randomness. Runs from the
# repo root of the copy.
set -eu
dest=$1
n=0
emit() {
	n=$((n + 1))
	{
		printf 'go test fuzz v1\n[]byte("'
		for b in "$@"; do printf '\\x%02x' "$b"; done
		printf '")\n'
	} >"$dest/orh-inv-$n"
}
emit 6 0 6 0 2 0 2 0
emit 10 0 10 0 2 0 2 0
emit 30 0 30 0 2 0 2 0
emit 2 0 2 0
emit 2 0 0 0
echo "replay: wrote $n inputs to $dest" >&2
