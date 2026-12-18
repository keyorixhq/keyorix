#!/usr/bin/env bash
# Writes the replay corpus of the canary-sweep-* entries into $1 (server/http's
# testdata/fuzz/FuzzCanaryRouteSweep). Arguments of the fuzz func: rsel uint16,
# psel uint8, ssel uint8, mut []byte. The committed seeds reach 3 of the ~394 routes,
# so a plant in any other handler is invisible to them. This writes one input per
# route index as the admin principal (psel 0) with request shape 3 (json-full: every
# secret-class body key carries a canary; routes without a body fall back to another
# shape through the modulo). The sweep indexes routes modulo the route count, so a
# count that grows or shrinks still gets every route once; 420 covers today's 394.
# Runs from the repo root of the copy.
set -eu
dest=$1
n=0
while [ "$n" -lt 420 ]; do
	printf 'go test fuzz v1\nuint16(%d)\nuint8(0)\nuint8(3)\n[]byte("")\n' "$n" >"$dest/orh-route-$n"
	n=$((n + 1))
done
echo "replay: wrote $n inputs to $dest" >&2
