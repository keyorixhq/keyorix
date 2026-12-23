#!/usr/bin/env bash
# Resumable driver around gremlins (MUTD-1). See docs/fuzzing/mutation-resumable.md.
#
# gremlins cannot resume and cannot select mutants by id, so the unit of work
# here is ONE FILE: one `gremlins unleash` per source file, every other file
# of the package excluded with -E. The finished result is stored in a ledger
# directory under a key of (file sha256, package test-tree sha256, gremlins
# version, flags). A file whose key is already in the ledger is skipped, so a
# stop (SIGINT/SIGTERM/SIGKILL) loses at most the file in progress.
#
# This script does not change run-mutation.sh or the timer; it is a tool.
#
# Usage:
#   mutation-resumable.sh --package internal/core --ledger DIR [--files-from LIST]
#                         [--max-files N] [--dry-run] [--report] [--strict]
#                         [-- <extra gremlins unleash flags>]
# Environment: KEYORIX_REPO (default: current directory), GREMLINS (default: gremlins).
set -euo pipefail

usage() { sed -n '/^# Usage:/,/^# Environment/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

pkg="" ledger="" files_from="" max_files=0 dry=0 report=0 strict=0
extra=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --package) pkg="${2:?}"; shift 2 ;;
    --ledger) ledger="${2:?}"; shift 2 ;;
    --files-from) files_from="${2:?}"; shift 2 ;;
    --max-files) max_files="${2:?}"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    --report) report=1; shift ;;
    --strict) strict=1; shift ;;
    --) shift; extra=("$@"); break ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
[[ -n "$ledger" ]] || { echo "--ledger is required" >&2; usage; }
[[ "$max_files" =~ ^[0-9]+$ ]] || { echo "--max-files must be a number" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

GREMLINS="${GREMLINS:-gremlins}"
REPO="${KEYORIX_REPO:-$PWD}"
cd "$REPO"
mkdir -p "$ledger"
ledger="$(cd "$ledger" && pwd)"

sha() { sha256sum "$1" | cut -d' ' -f1; }

# ---- file list -------------------------------------------------------------
# Non-test .go files under the package tree (gremlins ./pkg also mutates
# subpackages, as the auditverify/anchorbundle note in run-mutation.sh says),
# or the list given by --files-from (repo-relative paths; # comments allowed).
all_sources() {
  find "$pkg" -type f -name '*.go' ! -name '*_test.go' ! -path '*/testdata/*' | LC_ALL=C sort
}
if [[ -n "$pkg" ]]; then
  pkg="${pkg#./}"; pkg="${pkg%/}"
  [[ -d "$pkg" ]] || { echo "package dir not found: $pkg" >&2; exit 2; }
fi
targets=()
if [[ -n "$files_from" ]]; then
  while IFS= read -r line; do
    line="${line%%#*}"; line="${line//[$'\t\r ']/}"
    [[ -n "$line" ]] && targets+=("${line#./}")
  done <"$files_from"
elif [[ -n "$pkg" ]]; then
  while IFS= read -r f; do targets+=("$f"); done < <(all_sources)
elif ((report)); then
  :  # report without a package lists the ledger only
else
  echo "--package or --files-from is required" >&2; usage
fi
[[ -n "$pkg" ]] || ((report)) || { echo "--package is required (the package whose tests run)" >&2; exit 2; }
# A target outside the package would have every package file excluded, gremlins
# would see zero mutants and the file would be recorded as done: reject it.
for f in ${targets[@]+"${targets[@]}"}; do
  [[ "$f" == "$pkg/"* ]] || { echo "target is not under --package $pkg/: $f" >&2; exit 2; }
done

# ---- key -------------------------------------------------------------------
test_tree_sha() {
  find "$pkg" -type f \( -name '*_test.go' -o -path '*/testdata/*' \) -print0 \
    | LC_ALL=C sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1
}
sources_sha() { # --strict: every non-test source of the package, so a change to a sibling file invalidates too
  all_sources | tr '\n' '\0' | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1
}
src_sha=""  # computed once, not per file
if ((strict)) && [[ -n "$pkg" ]]; then src_sha="$(sources_sha)"; fi
gremlins_version() { "$GREMLINS" version 2>&1 | head -1 || true; }
flags_string() { printf '%s ' "${extra[@]+"${extra[@]}"}" "strict=$strict"; }

key_for() { # file test_sha version flags
  printf 'file=%s\nfile_sha=%s\ntest_tree=%s\nsources=%s\ngremlins=%s\nflags=%s\n' \
    "$1" "$(sha "$1")" "$2" "$src_sha" "$3" "$4" | sha256sum | cut -d' ' -f1
}
slug() { printf '%s' "$1" | tr '/.' '__'; }
entry_glob_for_key() { compgen -G "$ledger/*--$1.json" | head -1 || true; }

# ---- report ----------------------------------------------------------------
do_report() {
  local cur_keys=""
  if [[ -n "$pkg" ]]; then
    local ts ver fl f
    ts="$(test_tree_sha)"; ver="$(gremlins_version)"; fl="$(flags_string)"
    for f in "${targets[@]}"; do [[ -f "$f" ]] && cur_keys+="$f $(key_for "$f" "$ts" "$ver" "$fl")"$'\n'; done
  fi
  shopt -s nullglob
  local entries=("$ledger"/*--*.json)
  if ((${#entries[@]} == 0)); then echo "ledger $ledger is empty"; return 0; fi
  # one entry per file: the one matching the key the driver treats as current,
  # else the newest
  jq -s -r --arg cur "$cur_keys" '
    ($cur | split("\n") | map(select(length>0) | split(" ") | {(.[0]): .[1]}) | add // {}) as $curk
    | sort_by(.date) | group_by(.file)
    | map(. as $g | (map(select(.key == ($curk[$g[0].file] // ""))) | last) // ($g | last))
    | map(. as $e | {file, date, key,
        k: ([$e.result.files[]?.mutations[]?.status] | group_by(.) | map({(.[0]): length}) | add // {}),
        state: (if ($curk|length)==0 then "-" elif ($curk[$e.file] // "") == $e.key then "current"
                elif ($curk[$e.file] // null) == null then "gone" else "stale" end)})
    | (["FILE","KILLED","LIVED","NOT COVERED","TIMED OUT","DATE","STATE"] | @tsv),
      (.[] | [.file, (.k.KILLED//0), (.k.LIVED//0), (.k["NOT COVERED"]//0), (.k["TIMED OUT"]//0), .date, .state] | @tsv),
      ("TOTAL\t\(map(.k.KILLED//0)|add//0)\t\(map(.k.LIVED//0)|add//0)\t\(map(.k["NOT COVERED"]//0)|add//0)\t\(map(.k["TIMED OUT"]//0)|add//0)\t\(length) files\t")
  ' "${entries[@]}" | column -t -s $'\t'
}
if ((report)); then do_report; exit 0; fi

# ---- plan ------------------------------------------------------------------
ts="$(test_tree_sha)"; ver="$(gremlins_version)"; fl="$(flags_string)"
todo=() ; done_n=0
declare -A fkey
for f in "${targets[@]}"; do
  [[ -f "$f" ]] || { echo "skip (missing file): $f" >&2; continue; }
  k="$(key_for "$f" "$ts" "$ver" "$fl")"; fkey["$f"]="$k"
  if [[ -n "$(entry_glob_for_key "$k")" ]]; then done_n=$((done_n+1)); else todo+=("$f"); fi
done
if ((dry)); then
  echo "package: $pkg  gremlins: ${ver:-unknown}  test-tree: ${ts:0:12}  ledger: $ledger"
  for f in "${targets[@]}"; do
    [[ -f "$f" ]] || continue
    if [[ -n "$(entry_glob_for_key "${fkey[$f]}")" ]]; then echo "DONE  $f"; else echo "TODO  $f"; fi
  done
  echo "plan: ${#todo[@]} to run, $done_n already in ledger" \
       "$( ((max_files)) && echo "(--max-files $max_files limits this invocation)")"
  exit 0
fi

# ---- run -------------------------------------------------------------------
work="$(mktemp -d "${TMPDIR:-/tmp}/mutres.XXXXXX")"
child=0 cur_tmp=""
cleanup() { rm -rf "$work"; [[ -n "$cur_tmp" ]] && rm -f "$cur_tmp"; true; }
on_signal() {
  echo "interrupted: dropping the file in progress, ledger keeps finished files" >&2
  if ((child)); then kill -TERM "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; fi
  cleanup; exit 130
}
trap on_signal INT TERM
trap cleanup EXIT

failed=0 ran=0
for f in "${todo[@]}"; do
  if ((max_files)) && ((ran >= max_files)); then echo "stopping at --max-files $max_files"; break; fi
  excl=()
  while IFS= read -r o; do
    [[ "$o" == "$f" ]] && continue
    esc="$(printf '%s' "$o" | sed 's/[][\.*^$+?(){}|]/\\&/g')"
    excl+=(-E "(^|/)${esc}\$")
  done < <(all_sources)
  out="$work/$ran.json"  # indexed, not slugged: distinct paths can slug to one name
  rm -f "$out"
  echo "=== $(date -u +%FT%TZ) $f ($((ran+1))/${#todo[@]} to run) ==="
  t0=$SECONDS
  set +e
  "$GREMLINS" unleash "${excl[@]}" -o "$out" ${extra[@]+"${extra[@]}"} "./$pkg" >"$work/log" 2>&1 &
  child=$!
  wait "$child"; status=$?
  child=0
  set -e
  dur=$((SECONDS - t0))
  nomut=0
  if [[ ! -e "$out" && $status -eq 0 ]]; then
    # gremlins exits 0 and writes no -o file when the file has no mutants
    printf '{"files":[]}\n' >"$out"; nomut=1
  fi
  if ! jq -e '.files' "$out" >/dev/null 2>&1; then
    echo "FAILED $f: no usable result (gremlins exit $status); not recorded. Last log lines:" >&2
    tail -n 5 "$work/log" >&2 || true
    failed=$((failed+1)); ran=$((ran+1)); continue
  fi
  # fail closed unless every file in the result is the one under test
  if ! jq -e --arg f "$f" '(.files|length)<=1 and all(.files[]; .file_name==$f or (.file_name|endswith("/"+$f)))' "$out" >/dev/null 2>&1; then
    echo "FAILED $f: result names other files: $(jq -r '[.files[].file_name] | join(", ")' "$out" 2>/dev/null); not recorded" >&2
    failed=$((failed+1)); ran=$((ran+1)); continue
  fi
  k="${fkey[$f]}"
  final="$ledger/$(slug "$f")--$k.json"
  cur_tmp="$ledger/.tmp-$(slug "$f")-$$"
  jq -n --arg key "$k" --arg file "$f" --arg pkg "$pkg" --arg fsha "$(sha "$f")" --arg tsha "$ts" \
        --arg ver "$ver" --arg flags "$fl" --arg date "$(date -u +%FT%TZ)" --argjson dur "$dur" \
        --argjson strict "$strict" --argjson nomut "$nomut" --slurpfile res "$out" \
     '{key:$key,file:$file,package:$pkg,file_sha256:$fsha,test_tree_sha256:$tsha,gremlins_version:$ver,
       flags:$flags,strict:($strict==1),no_mutants:($nomut==1),date:$date,duration_s:$dur,result:$res[0]}' >"$cur_tmp"
  mv "$cur_tmp" "$final"; cur_tmp=""
  echo "recorded $f (${dur}s)$( ((nomut)) && echo ' no mutants')"
  ran=$((ran+1))
done
echo "done: ran $ran, failed $failed, skipped (already in ledger) $done_n"
((failed == 0))
