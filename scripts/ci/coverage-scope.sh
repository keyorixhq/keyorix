#!/usr/bin/env bash
# scripts/ci/coverage-scope.sh -- which packages the coverage floor is about (COV-SCOPE-1).
#
# The coverage floor protects code that reaches users. Developer tooling (the
# fuzz harnesses, scripts/, tools/, test fakes and helpers) is tested for what it
# claims, not for a percentage, and each new tool used to lower the one global
# number until a PR that has nothing to do with it failed the merge queue. So the
# floor is split by one rule that needs no list to maintain:
#
#   shipped    a package linked into a binary we ship (go list -deps of the
#              Makefile's shipped builds). Held to COVERAGE_FLOOR.
#   dev-only   every other package in the profile. Held to the lower
#              COVERAGE_FLOOR_OTHER, so tooling cannot rot unnoticed.
#
# A new tool is dev-only the moment it is written; a package a shipped binary
# starts importing is counted from that PR on.
#
# Usage:
#   coverage-scope.sh shipped-packages
#       Prints the shipped packages, one module-relative path per line (the root
#       package is "."), sorted. Run from the repository root. Exits 2 when the
#       list looks wrong (too short, or "server" missing): a floor computed
#       against a broken list would pass for the wrong reason.
#   coverage-scope.sh split PROFILE SHIPPED_LIST OUT_SHIPPED OUT_OTHER
#       Splits a coverage profile by package into two profiles (each with the
#       "mode:" line). A block whose package is not in SHIPPED_LIST goes to
#       OUT_OTHER.
#
# The shipped builds (keep in step with the Makefile and the release targets):
#   ./server                      keyorix-server, with and without the
#                                 noaws,noazure,nogcp air-gap tags
#   ./cmd/keyorix-mcp             MCP server
#   ./cmd/keyorix-k8s-sync        Kubernetes sync agent
#   cli (its own module)          keyorix CLI, GOWORK=off as the Makefile builds it
# Counting a binary that is not really shipped only makes the floor stricter.
set -euo pipefail

mod=github.com/keyorixhq/keyorix
min_shipped=50

shipped_packages() {
  {
    go list -deps ./server ./cmd/keyorix-mcp ./cmd/keyorix-k8s-sync
    go list -deps -tags noaws,noazure,nogcp ./server
    (cd cli && GOWORK=off go list -deps .)
  } | awk -v mod="$mod" '
    $0 == mod { print "."; next }
    index($0, mod "/") == 1 { print substr($0, length(mod) + 2) }
  ' | sort -u
}

cmd_shipped_packages() {
  local list n
  list=$(shipped_packages)
  n=$(printf '%s\n' "$list" | grep -c . || true)
  if [ "$n" -lt "$min_shipped" ] || ! printf '%s\n' "$list" | grep -qx 'server'; then
    echo "coverage-scope: shipped package list looks wrong ($n packages, need >= $min_shipped and 'server')" >&2
    exit 2
  fi
  printf '%s\n' "$list"
}

cmd_split() {
  local profile=${1:?profile} list=${2:?shipped list} out_shipped=${3:?out shipped} out_other=${4:?out other}
  [ -s "$list" ] || { echo "coverage-scope: empty shipped list $list" >&2; exit 2; }
  awk -v mod="$mod" -v list="$list" -v oshipped="$out_shipped" -v oother="$out_other" '
    BEGIN {
      while ((getline p < list) > 0) shipped[p] = 1
      printf "" > oshipped; printf "" > oother
    }
    /^mode:/ { print > oshipped; print > oother; next }
    NF == 0 { next }
    {
      f = $0; sub(/:[^:]*$/, "", f)                 # file path before ":start,end n c"
      if (index(f, mod "/") == 1) f = substr(f, length(mod) + 2)
      d = f; if (!sub(/\/[^\/]*$/, "", d)) d = "."  # directory = package
      if (d in shipped) print > oshipped; else print > oother
    }
  ' "$profile"
}

case "${1:-}" in
  shipped-packages) cmd_shipped_packages ;;
  split) shift; cmd_split "$@" ;;
  *) echo "usage: $0 shipped-packages | split PROFILE SHIPPED_LIST OUT_SHIPPED OUT_OTHER" >&2; exit 2 ;;
esac
