#!/usr/bin/env bash
# Relearn the auth state machine and diff it against the committed baseline
# (server/http/testdata/auth_fsm_snapshot.json). See docs/fuzzing/auth-fsm-diff.md.
#
# Usage:
#   scripts/fuzz/auth-fsm-diff.sh                     relearn (minutes), diff against the baseline
#   scripts/fuzz/auth-fsm-diff.sh --update            relearn and replace the baseline with the result
#   scripts/fuzz/auth-fsm-diff.sh --compare OLD NEW   diff two snapshot files, no learning
#   scripts/fuzz/auth-fsm-diff.sh --out DIR           snapshot, diff and log (default .scratch/auth-fsm-diff)
#   scripts/fuzz/auth-fsm-diff.sh --seed N            random-walk seed (default 1, the baseline's)
#   scripts/fuzz/auth-fsm-diff.sh --max-queries N     query budget (default 60000)
#
# The test binary is built once into DIR and run from server/http (the test
# reads testdata/ relative to its package). The commit recorded in the
# snapshot is `git rev-parse --short=12 HEAD`.
#
# Exit status: 0 = same machine as the baseline (or --update wrote it),
# 1 = the machine differs (the diff is printed and kept in DIR), 2 = usage or
# an incomplete learn.
# Bash 3.2 compatible (macOS /bin/bash); no dependency beyond go and git.
set -u

OUT=".scratch/auth-fsm-diff"
MODE="diff"
OLD=""
NEW=""
SEED=""
MAXQ=""

usage() { sed -n '2,20p' "$0" >&2; exit 2; }

while [ $# -gt 0 ]; do
	case "$1" in
	--update) MODE="update" ;;
	--compare)
		[ $# -ge 3 ] || usage
		MODE="compare"; OLD="$2"; NEW="$3"; shift 2 ;;
	--out) [ $# -ge 2 ] || usage; OUT="$2"; shift ;;
	--seed) [ $# -ge 2 ] || usage; SEED="$2"; shift ;;
	--max-queries) [ $# -ge 2 ] || usage; MAXQ="$2"; shift ;;
	-h|--help) usage ;;
	*) echo "auth-fsm-diff: unknown argument $1" >&2; usage ;;
	esac
	shift
done

ROOT=$(git rev-parse --show-toplevel) || exit 2
cd "$ROOT" || exit 2
mkdir -p "$OUT" || exit 2
OUT=$(cd "$OUT" && pwd)
abs() { case "$1" in /*) echo "$1" ;; *) echo "$ROOT/$1" ;; esac; }

BIN="$OUT/http.test"
echo "auth-fsm-diff: building server/http test binary" >&2
GOFLAGS= go test -c -o "$BIN" ./server/http || exit 2

if [ "$MODE" = "compare" ]; then
	(cd server/http && KEYORIX_AUTH_FSM_SNAPSHOT_OLD=$(abs "$OLD") KEYORIX_AUTH_FSM_SNAPSHOT_NEW=$(abs "$NEW") \
		"$BIN" -test.run '^TestAuthFSM_SnapshotCompare$' -test.v)
	[ $? -eq 0 ] && exit 0
	exit 1
fi

SNAP="$OUT/auth_fsm_snapshot.json"
rm -f "$SNAP" "$SNAP.diff"
export KEYORIX_AUTH_FSM_LEARN=1
export KEYORIX_AUTH_FSM_SNAPSHOT_OUT="$SNAP"
export KEYORIX_AUTH_FSM_COMMIT=$(git rev-parse --short=12 HEAD)
[ -n "$SEED" ] && export KEYORIX_AUTH_FSM_SEED="$SEED"
[ -n "$MAXQ" ] && export KEYORIX_AUTH_FSM_MAX_QUERIES="$MAXQ"
echo "auth-fsm-diff: learning (several minutes); log in $OUT/learn.log" >&2
(cd server/http && "$BIN" -test.run '^TestAuthFSM_SnapshotUpToDate$' -test.v -test.timeout 15m) > "$OUT/learn.log" 2>&1
rc=$?

if [ ! -s "$SNAP" ]; then
	echo "auth-fsm-diff: no snapshot written (incomplete learn or build failure):" >&2
	tail -n 20 "$OUT/learn.log" >&2
	exit 2
fi
[ -s "$SNAP.diff" ] && cat "$SNAP.diff"

if [ "$MODE" = "update" ]; then
	cp "$SNAP" server/http/testdata/auth_fsm_snapshot.json || exit 2
	echo "auth-fsm-diff: baseline replaced; commit it with the change that explains the diff above" >&2
	exit 0
fi
if [ $rc -eq 0 ]; then
	echo "auth-fsm-diff: same machine as the baseline" >&2
	exit 0
fi
echo "auth-fsm-diff: the learned machine differs from the baseline (snapshot $SNAP)" >&2
exit 1
