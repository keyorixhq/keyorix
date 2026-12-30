#!/usr/bin/env bash
# kubeconform.sh: kubeconform with the chart's Kubernetes schemas read from this repository first
# (RC-PATH-TAILS-1). Arguments are passed to kubeconform unchanged.
#
#   helm template kx deploy/helm/keyorix ... | scripts/ci/kubeconform.sh -strict -summary -kubernetes-version 1.29.0
#
# Why: by default kubeconform downloads every schema it needs from raw.githubusercontent.com. The
# scheduled CI run of 2026-12-25 (job helm-chart) failed because that download failed for 9 of the 17
# rendered resources ("failed downloading schema at https://raw.githubusercontent.com/yannh/...
# giving up after 3 attempt(s)"; Valid: 8, Errors: 9), not because the chart was wrong. kubeconform had
# already retried each download 3 times, so a retry wrapper (scripts/ci/retry-net.sh) would not help:
# the schemas have to come from disk.
#
# What it does:
#   1. -schema-location points at scripts/ci/kubeconform-schemas/ (the layout of
#      yannh/kubernetes-json-schema: <version>-standalone-strict/<kind>-<group>-<version>.json), so every
#      kind the chart renders is read from disk, with no network.
#   2. Then the default remote location, for a kind that is not vendored. A kind the chart starts to
#      render without a vendored schema is caught by kubeconform_test.go (it renders the chart and
#      validates it with KUBECONFORM_OFFLINE=1), so the remote location is a safety net, not the path.
#
# Empty stdin (no file argument and nothing but whitespace piped in) is refused with exit 2, so a
# failed render upstream of the pipe fails here instead of validating 0 resources.
#
# KUBECONFORM_OFFLINE=1  no remote location at all: a kind without a vendored schema FAILS (never
#                        skipped). Used by the test, and for a machine without network.
# KUBECONFORM_BIN        the kubeconform binary (default: ./kubeconform, then PATH).
# KUBECONFORM_SCHEMAS    the vendored schema directory (test hook; default: next to this script).
#
# Only the -kubernetes-version values that have a directory under kubeconform-schemas/ are vendored;
# kubeconform-schemas/README.md says how a version or a kind is added.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
schemas=${KUBECONFORM_SCHEMAS:-$here/kubeconform-schemas}

log() { printf 'kubeconform.sh: %s\n' "$*" >&2; }

bin=${KUBECONFORM_BIN:-}
if [ -z "$bin" ]; then
  if [ -x ./kubeconform ]; then bin=./kubeconform
  elif command -v kubeconform >/dev/null 2>&1; then bin=$(command -v kubeconform)
  else
    log "kubeconform not found (looked for KUBECONFORM_BIN, ./kubeconform and PATH); install the pinned version (scripts/ci/tool-versions.env)"
    exit 127
  fi
fi

if [ ! -d "$schemas" ]; then
  log "vendored schema directory $schemas is missing"
  exit 2
fi

args=(-schema-location "$schemas/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json")
if [ "${KUBECONFORM_OFFLINE:-}" = 1 ]; then
  log "offline: schemas from $schemas only, no download"
else
  args+=(-schema-location default)
  log "schemas from $schemas first, then the default remote location"
fi

# No file argument means kubeconform reads stdin. An empty stdin there is "0 resources found", exit 0:
# a `helm template ... | kubeconform.sh` whose render failed would pass. So stdin is buffered first
# and input with nothing but whitespace is refused.
reads_stdin=1
skip_value=0
end_of_flags=0
for a in "$@"; do
  if [ "$skip_value" = 1 ]; then skip_value=0; continue; fi
  if [ "$end_of_flags" = 0 ]; then
    case $a in
      --) end_of_flags=1; continue ;;
      -) continue ;;
      -*=*) continue ;;
      -cache|--cache|-ignore-filename-pattern|--ignore-filename-pattern|-kubernetes-version|--kubernetes-version|\
      -n|--n|-output|--output|-reject|--reject|-schema-location|--schema-location|-skip|--skip)
        skip_value=1; continue ;;
      -*) continue ;;
    esac
  fi
  [ "$a" = - ] && continue
  reads_stdin=0
  break
done

if [ "$reads_stdin" = 1 ]; then
  tmp=$(mktemp "${TMPDIR:-/tmp}/kubeconform-stdin.XXXXXX") || { log "cannot create a temp file for stdin"; exit 2; }
  if ! cat >"$tmp"; then
    rm -f "$tmp"
    log "reading stdin failed"
    exit 2
  fi
  if ! grep -q '[^[:space:]]' "$tmp"; then
    rm -f "$tmp"
    log "empty input: nothing to validate (did the render fail?)"
    exit 2
  fi
  log "validating $(wc -c <"$tmp" | tr -d ' ') bytes from stdin"
  # keep the buffered copy open as stdin and unlink it, so nothing is left behind after exec
  exec 0<"$tmp"
  rm -f "$tmp"
fi
exec "$bin" "${args[@]}" "$@"
