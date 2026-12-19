#!/usr/bin/env bash
# Diff-scoped mutation gate: mutates only the Go lines a PR changes in the security-critical
# packages listed in diff-mutate.conf. See docs/fuzzing/diff-mutation-gate.md.
#
# Usage: diff-mutate.sh --base <ref> [--head <ref>] [--merge-base] [--dry-run]
#                       [--max-mutants N] [--max-seconds N] [--workers N] [--out DIR]
#                       [--allow-truncated] [--show-survivors]
# Run it from the clone, with the head ref checked out. Exit: 0 pass/nothing in scope,
# 1 survivor without an equivalents entry, 2 usage/config, 3 baseline red or infra error,
# 4 truncated (cap or wall clock reached).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v python3 >/dev/null || { echo "diff-mutate: python3 is required" >&2; exit 2; }
command -v go >/dev/null || { echo "diff-mutate: go is required" >&2; exit 2; }
# One Go build cache (the shared default); temp files go to GOTMPDIR (RAM disk on the Mac sessions).
exec python3 "$here/diff_mutate.py" "$@"
