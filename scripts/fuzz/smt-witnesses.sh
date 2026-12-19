#!/usr/bin/env bash
# Regenerates the SMT decision witnesses (docs/formal/smt-decisions, SMT-DECISION-1) and
# checks the encoding: properties P-a..P-d, the source examples and the mutation check.
# Needs python3 and z3 on PATH; the Go replay tests that read the witnesses do not.
#
# Usage:
#   scripts/fuzz/smt-witnesses.sh            check, then rewrite witnesses.json
#   scripts/fuzz/smt-witnesses.sh --check    check only; fail if witnesses.json is stale
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
dir="$root/docs/formal/smt-decisions"
out="$dir/witnesses.json"
log() { printf 'smt-witnesses: %s\n' "$*" >&2; }

command -v z3 >/dev/null || { log "z3 not on PATH"; exit 2; }
log "solver: $(z3 --version)"
python3 "$dir/smtdec.py" all
python3 "$dir/mutation_check.py"

tmp=$(mktemp "${TMPDIR:-/tmp}/smt-witnesses.XXXXXX")
trap 'rm -f "$tmp"' EXIT
python3 "$dir/smtdec.py" witnesses "$tmp"
if [ "${1:-}" = "--check" ]; then
	if ! cmp -s "$tmp" "$out"; then
		log "witnesses.json is stale: run scripts/fuzz/smt-witnesses.sh"
		exit 1
	fi
	log "witnesses.json is current"
	exit 0
fi
cp "$tmp" "$out"
log "wrote $out"
log "replay: go test ./internal/core/rules/ ./internal/core/ -run 'TestSMT'"
