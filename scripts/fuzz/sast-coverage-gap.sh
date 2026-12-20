#!/usr/bin/env bash
# sast-coverage-gap.sh: cross the sink inventory (tools/sinkinv) with coverage
# from fuzz seed replay and from unit tests, and write the ranked gap list.
#
#   scripts/fuzz/sast-coverage-gap.sh [--reuse] [--cover-dir DIR] [--recent-days N]
#                                     [--dast-profile DIR|FILE] [--no-write-docs]
#
# Outputs (unless --no-write-docs): docs/fuzzing/sast-coverage-gap.md (top 30)
# and docs/fuzzing/sast-coverage-gap.tsv (all rows). Design and limits:
# docs/fuzzing/sast-coverage-gap-design.md.
#
# Replay is `go test -run '^Fuzz'` with the committed seed corpora: no mutation,
# 60 s cap per package. The inventory and the join are deterministic for fixed
# profiles; `--reuse` keeps profiles from an earlier run in --cover-dir.
# --dast-profile takes a Go text coverage file, or a GOCOVERDIR directory that
# is converted with `go tool covdata textfmt`; without it the output is
# exactly the output without the DAST column.
set -euo pipefail

# Every action, skip and error is printed and appended to $cover/actions.log.
act() { echo "sast-coverage-gap: $1 ${2:-}" | tee -a "${cover:-.}/actions.log" >&2; }

reuse=0 cover=.scratch/sast-cov days=90 dast="" write_docs=1
while [ $# -gt 0 ]; do
	case "$1" in
	--reuse) reuse=1 ;;
	--cover-dir) cover=$2; shift ;;
	--recent-days) days=$2; shift ;;
	--dast-profile) dast=$2; shift ;;
	--no-write-docs) write_docs=0 ;;
	-h | --help) sed -n '2,16p' "$0"; exit 0 ;;
	*) echo "sast-coverage-gap: unknown flag $1" >&2; exit 2 ;;
	esac
	shift
done

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$cover/fuzz" "$cover/unit"
tool="$cover/sinkinv"

act "build" "tools/sinkinv"
go build -o "$tool" ./tools/sinkinv
"$tool" scan -root . >"$cover/inventory.tsv"

# Production packages that hold a sink row: the -coverpkg set.
awk -F'\t' 'NR>1 && $1 !~ /^(scripts|tools|fuzz|fuzzkit|devtools|internal\/fuzzutil|internal\/testutil)\// {d=$1; sub(/\/[^\/]*$/,"",d); print d}' "$cover/inventory.tsv" | sort -u >"$cover/sink-pkgs.txt"
coverpkg=$(sed 's|^|./|' "$cover/sink-pkgs.txt" | paste -sd, -)

# Fuzz packages of this module (nested modules cannot be named from the root).
grep -rl --exclude-dir=node_modules --exclude-dir=.scratch --exclude-dir=.git --exclude-dir=web --include='*_test.go' -E '^func Fuzz[A-Za-z0-9_]*\(' . | xargs -n1 dirname | sort -u | sed 's|^\./||' |
	while read -r d; do [ -f "$d/go.mod" ] || { d2=$d; while [ "$d2" != . ] && [ ! -f "$d2/go.mod" ]; do d2=$(dirname "$d2"); done; [ "$d2" = . ] && echo "$d"; }; done >"$cover/fuzz-pkgs.txt"
act "fuzz packages" "$(wc -l <"$cover/fuzz-pkgs.txt" | tr -d ' ')"

if [ "$reuse" = 0 ]; then
	rm -f "$cover"/fuzz/*.out "$cover"/unit/*.out "$cover"/fail.txt
	n=0
	while read -r d; do
		n=$((n + 1))
		out="$cover/fuzz/$(echo "$d" | tr / _).out"
		act "fuzz replay" "$d"
		go test -run '^Fuzz' -count=1 -timeout 60s -covermode=set -coverpkg="$coverpkg" -coverprofile="$out" "./$d" >"$cover/fuzz/$(echo "$d" | tr / _).log" 2>&1 ||
			{ act "SKIP replay failed or did not build (profile kept if written)" "$d"; echo "fuzz $d" >>"$cover/fail.txt"; }
	done <"$cover/fuzz-pkgs.txt"
	# Unit tests of every package that holds a sink or a fuzz target; Fuzz seeds excluded.
	sort -u "$cover/sink-pkgs.txt" "$cover/fuzz-pkgs.txt" >"$cover/unit-pkgs.txt"
	while read -r d; do
		out="$cover/unit/$(echo "$d" | tr / _).out"
		act "unit tests" "$d"
		go test -short -skip '^Fuzz' -count=1 -timeout 120s -covermode=set -coverpkg="$coverpkg" -coverprofile="$out" "./$d" >"$cover/unit/$(echo "$d" | tr / _).log" 2>&1 ||
			{ act "SKIP unit run failed (profile kept if written)" "$d"; echo "unit $d" >>"$cover/fail.txt"; }
	done <"$cover/unit-pkgs.txt"
else
	act "reuse" "$cover"
fi

dast_arg=()
if [ -n "$dast" ]; then
	if [ -d "$dast" ]; then
		act "dast: covdata textfmt" "$dast"
		go tool covdata textfmt -i="$dast" -o="$cover/dast.out"
		dast_arg=(-dast "$cover/dast.out")
	elif [ -f "$dast" ]; then
		dast_arg=(-dast "$dast")
	else
		echo "sast-coverage-gap: --dast-profile $dast is neither a file nor a directory" >&2
		exit 2
	fi
fi

# Recent window: files changed in the `days` before the HEAD commit (not wall clock).
head_ts=$(git log -1 --format=%ct HEAD)
git log --since="$((head_ts - days * 86400))" --format= --name-only HEAD | sort -u >"$cover/recent.txt"
# Package dirs named by an ADR conformance row (column 2).
cat docs/adr-conformance-enforced.d/*.tsv 2>/dev/null | cut -f2 | sed 's|^\./||' | sort -u >"$cover/adr-dirs.txt"

fuzz_list=$(find "$cover/fuzz" -name "*.out" | sort | paste -sd, -)
unit_list=$(find "$cover/unit" -name "*.out" | sort | paste -sd, -)
tsv="$cover/gap.tsv" md="$cover/gap.md"
act "join" "fuzz profiles: $(echo "$fuzz_list" | tr ',' '\n' | grep -c . || true), unit profiles: $(echo "$unit_list" | tr ',' '\n' | grep -c . || true)"
"$tool" join -root . -fuzz "$fuzz_list" -unit "$unit_list" ${dast_arg[@]+"${dast_arg[@]}"} \
	-recent "$cover/recent.txt" -adr "$cover/adr-dirs.txt" -tsv "$tsv" -md "$md" -top 30

if [ "$write_docs" = 1 ]; then
	cp "$tsv" docs/fuzzing/sast-coverage-gap.tsv
	cp "$md" docs/fuzzing/sast-coverage-gap.md
	act "wrote" "docs/fuzzing/sast-coverage-gap.{md,tsv}"
fi
[ -f "$cover/fail.txt" ] && act "runs that failed (their coverage is partial)" "$(wc -l <"$cover/fail.txt" | tr -d ' ')"
act "done" ""
