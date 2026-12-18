#!/usr/bin/env bash
# Writes the replay corpus of the keylifecycle-process-* entries into $1 (server/admin's
# testdata/fuzz/FuzzKeyLifecycleProcess). A plain `go test` skips every seed that
# TestKeyLifecycleProcessReplay already runs (byte-equal programs), and the lock seeds
# (concurrent_rotate, kill_lockholder) are among them, so a plant in the key lock is
# invisible to the target. These programs are the same lock programs plus one trailing
# create step: not byte-equal to a replay case, so the target runs them.
# Runs from the repo root of the copy.
set -eu
dest=$1
printf 'go test fuzz v1\n[]byte("\\x00\\x00\\x00\\x08\\x00\\x00\\x00\\x00\\x00")\n' >"$dest/orh-concurrent-rotate"
printf 'go test fuzz v1\n[]byte("\\x00\\x00\\x00\\x09\\x00\\x00\\x00\\x00\\x00")\n' >"$dest/orh-kill-lockholder"
echo "replay: wrote 2 inputs to $dest" >&2
