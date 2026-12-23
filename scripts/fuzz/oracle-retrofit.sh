#!/usr/bin/env bash
# Replays the committed seeds and f.Add inputs of existing fuzz harnesses under extra
# oracles they were never written with. Replay only: no mutation, <= 60 s per package.
#   scripts/fuzz/oracle-retrofit.sh [--race] [--only <pkg>] [--count N] [--list]
#   scripts/fuzz/oracle-retrofit.sh --digest <dir> [--only <target-substring>]
# Oracles (comma list in KX_RETROFIT_ORACLES, default all): goroutine errlog time mem
# panic race replay. Output: .scratch/oracle-retrofit/{report.tsv,summary.tsv}.
# --digest replays the same committed corpora through the stateless probes of
# internal/fuzzutil/archdiff and writes <dir>/<target>/<seed-sha256>.digest lines (target,
# seed sha256, result digest, Go version, GOARCH, commit, GOOS) for the cross-architecture
# comparison, see docs/fuzzing/arch-diff.md. It runs no oracle and writes no seed bytes.
set -uo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT" || exit 2
act() { echo "oracle-retrofit: $1 $2" | tee -a "${OUT:-/dev/null}/actions.log" >&2; }

RACE=0 ONLY="" COUNT=3 LIST=0 DIGEST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --race) RACE=1 ;;
    --only) ONLY="$2"; shift ;;
    --count) COUNT="$2"; shift ;;
    --list) LIST=1 ;;
    --digest) DIGEST="$2"; shift ;;
    *) echo "usage: $0 [--race] [--only pkg] [--count N] [--list] | --digest dir [--only target]" >&2; exit 2 ;;
  esac
  shift
done
TARGETS=scripts/fuzz/oracle-retrofit.targets
ALLOW=scripts/fuzz/oracle-retrofit.allow.tsv
OUT=$ROOT/.scratch/oracle-retrofit
WORK=${TMPDIR:-$ROOT/tmp}/oracle-retrofit
[ "$LIST" = 1 ] && { grep -v '^#' "$TARGETS"; exit 0; }
if [ -n "$DIGEST" ]; then
  mkdir -p "$DIGEST" "$WORK" "$OUT" || exit 2
  act build "archdiff"
  go build -o "$WORK/archdiff" ./internal/fuzzutil/archdiff/cmd/archdiff || { act error "archdiff build failed"; exit 2; }
  act digest "$DIGEST"
  "$WORK/archdiff" digest -root "$ROOT" -out "$DIGEST" -only "$ONLY" -commit "$(git rev-parse HEAD)" 2> "$WORK/archdiff.log" \
    || { act error "digest run failed, see $WORK/archdiff.log"; exit 2; }
  act finish "digests written to $DIGEST"
  exit 0
fi
mkdir -p "$OUT" "$WORK"
: > "$OUT/actions.log"
: > "$OUT/report.tsv"
JUDGE=$WORK/judge
act build "judge"
go build -o "$JUDGE" ./internal/fuzzutil/retrofit/judge || { act error "judge build failed"; exit 2; }

START=$(date +%s)
RACEFLAG=""; [ "$RACE" = 1 ] && RACEFLAG="-race"
while read -r pkg; do
  case "$pkg" in ''|'#'*) continue ;; esac
  [ -n "$ONLY" ] && [ "$ONLY" != "$pkg" ] && continue
  slug=$(echo "$pkg" | tr '/.' '__')
  name=$(go list -f '{{.Name}}' "$pkg" 2>/dev/null)
  if [ -z "$name" ]; then act skip "$pkg (go list failed)"; continue; fi
  abs=$(go list -f '{{.Dir}}' "$pkg")
  sed "s/__PKG__/$name/" internal/fuzzutil/retrofit/inject/zzz_retrofit_test.go.tmpl > "$WORK/$slug.inject.go"
  printf '{"Replace":{"%s/zzz_retrofit_test.go":"%s"}}\n' "$abs" "$WORK/$slug.inject.go" > "$WORK/$slug.overlay.json"
  act build "$pkg"
  # shellcheck disable=SC2086
  if ! go test -c -vet=off $RACEFLAG -overlay="$WORK/$slug.overlay.json" -o "$WORK/$slug.test" "$pkg" > "$OUT/$slug.build.log" 2>&1; then
    act skip "$pkg (test binary does not build, see $OUT/$slug.build.log)"
    printf '%s\treplay\tunclassified\ttest binary does not build\t\n' "$pkg" >> "$OUT/report.tsv"
    continue
  fi
  rm -f "$OUT/$slug.metrics"
  act replay "$pkg"
  # cwd = package dir: tests read testdata relative to it
  (cd "$abs" && KX_RETROFIT_OUT="$OUT/$slug.metrics" "$WORK/$slug.test" \
     -test.run '^Fuzz' -test.count="$COUNT" -test.v -test.timeout="${KX_RETROFIT_TIMEOUT:-600s}") > "$OUT/$slug.verbose" 2>&1
  code=$?
  "$JUDGE" -pkg "$pkg" -metrics "$OUT/$slug.metrics" -verbose "$OUT/$slug.verbose" -exit "$code" -allow "$ALLOW" >> "$OUT/report.tsv" \
    || { act error "judge failed for $pkg"; exit 2; }
done < "$TARGETS"

# access-policy oracles (identity swap, existence leakage): generated steps over the real
# router, run from the already built ./server/http test binary
if [ -z "$ONLY" ] || [ "$ONLY" = "./server/http" ]; then
  if [ -x "$WORK/__server_http.test" ] && [ -z "${KX_RETROFIT_SKIP_POLICY:-}" ]; then
    act replay "policy oracles (server/http)"
    (cd server/http && "$WORK/__server_http.test" -test.run '^TestOracleRetrofitPolicyOracles$' -test.v -test.timeout=60s) > "$OUT/policy.verbose" 2>&1
    pcode=$?
    if [ "$pcode" -ne 0 ]; then
      printf './server/http\tidentity-swap/existence-leak\tunclassified\t%s\t\n' "$(grep -m1 -E 'identity-swap|existence-leak|FAIL' "$OUT/policy.verbose" | tr '\t' ' ' | cut -c1-240)" >> "$OUT/report.tsv"
    fi
    grep -m1 'policy oracles:' "$OUT/policy.verbose" | sed 's/.*policy oracles: //' > "$OUT/policy.counts" || true
    act finish "policy oracles: $(cat "$OUT/policy.counts" 2>/dev/null)"
  else
    act skip "policy oracles (no server/http test binary or KX_RETROFIT_SKIP_POLICY set)"
  fi
fi
END=$(date +%s)

# per-oracle summary: packages judged, inputs replayed, verdicts by class
awk -F'\t' -v secs=$((END-START)) '
  $2=="#stats" { pk++; split($3,a,"="); inputs+=a[2]; next }
  { n[$2" "$3]++; o[$2]=1 }
  END {
    printf "packages judged\t%d\ninputs replayed (distinct, per package)\t%d\nruntime seconds\t%d\n", pk, inputs, secs
    for (k in n) printf "verdicts\t%s\t%d\n", k, n[k]
    if (length(o)==0) print "verdicts\tnone\t0"
  }' "$OUT/report.tsv" | sort > "$OUT/summary.tsv"
cat "$OUT/summary.tsv"
if awk -F'\t' '$3=="unclassified"{f=1} END{exit f?0:1}' "$OUT/report.tsv"; then
  act fail "unclassified verdicts in $OUT/report.tsv"
  exit 1
fi
act finish "no unclassified verdicts"
