#!/usr/bin/env bash
# Pins the `keyorix secret export` call line entrypoint.sh makes (issue #6096: the
# action passed project/environment NAMES while the CLI only took integer ids, so every
# run failed). Runs entrypoint.sh as a real subprocess with a fake `keyorix` on PATH
# (test/fixtures/mock_keyorix_argv.sh) that records its argv, and asserts:
#
#   names     --project/--env carry the input values verbatim (a name is never turned
#             into an id by the wrapper; the CLI resolves it)
#   ids       numeric inputs are passed through unchanged
#   defaults  with no project/environment input the documented defaults
#             (default / development) are passed
#   missing   no server or token input: fails before the CLI is called
#   failure   a failing `secret export` fails the action and writes nothing to GITHUB_ENV
#
# Uses the same checksum-verified-reuse setup as entrypoint_test.sh (mock curl serving
# the fake binary's own SHA-256), so no network is touched.
#
# Usage: integrations/github-action/test/entrypoint_call_line_test.sh
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
entrypoint="${script_dir}/../entrypoint.sh"
fixtures="${script_dir}/fixtures"

pass=0
fail=0
ok() {
  pass=$((pass + 1))
  echo "ok - $1"
}
bad() {
  fail=$((fail + 1))
  echo "not ok - $1"
}

workdir="$(mktemp -d "${TMPDIR:-/tmp}/entrypoint_call_line_test.XXXXXX")"
trap 'rm -rf "$workdir"' EXIT
mockbin="${workdir}/bin"
mkdir -p "$mockbin"
cp "${fixtures}/mock_keyorix_argv.sh" "${mockbin}/keyorix"
cp "${fixtures}/mock_curl_checksum_match.sh" "${mockbin}/curl"
chmod +x "${mockbin}/keyorix" "${mockbin}/curl"

# run_entrypoint <case-name> [VAR=value ...]: runs the entrypoint with the given extra
# environment; sets $rc, and leaves the recorded argv in $argv_log, stdout/stderr in
# ${workdir}/<case>.out/.err and the would-be $GITHUB_ENV in $github_env.
run_entrypoint() {
  local name="$1"
  shift
  argv_log="${workdir}/${name}.argv"
  github_env="${workdir}/${name}.github_env"
  : >"$argv_log"
  : >"$github_env"
  set +e
  env -i HOME="$workdir" TMPDIR="${TMPDIR:-/tmp}" PATH="${mockbin}:${PATH}" \
    MOCK_KEYORIX_PATH="${mockbin}/keyorix" MOCK_KEYORIX_ARGV_LOG="$argv_log" \
    INPUT_VERSION="v1.2.3" GITHUB_ENV="$github_env" \
    "$@" \
    bash "$entrypoint" >"${workdir}/${name}.out" 2>"${workdir}/${name}.err"
  rc=$?
  set -e
}

# export_call prints the recorded `secret export` invocation as one space-joined line.
export_call() {
  awk 'BEGIN{RS="--\n"; ORS="\n"} /^secret\nexport\n/ {gsub("\n"," "); sub(/ $/,""); print}' "$argv_log"
}

assert_call() {
  local label="$1" want="$2" got
  got="$(export_call)"
  if [[ "$rc" -eq 0 && "$got" == "$want" ]]; then
    ok "$label: ${got}"
  else
    bad "$label: rc=${rc}, call line '${got}', want '${want}'; stderr: $(cat "${workdir}/${label// /_}.err" 2>/dev/null)"
  fi
}

# --- names (the documented inputs from docs/CI_CD.md)
run_entrypoint names KEYORIX_SERVER=https://example.invalid KEYORIX_TOKEN=tok \
  INPUT_PROJECT=payments INPUT_ENVIRONMENT=production
assert_call names "secret export --project payments --env production --format json"

# --- ids
run_entrypoint ids KEYORIX_SERVER=https://example.invalid KEYORIX_TOKEN=tok \
  INPUT_PROJECT=7 INPUT_ENVIRONMENT=3
assert_call ids "secret export --project 7 --env 3 --format json"

# --- defaults (no project/environment input)
run_entrypoint defaults KEYORIX_SERVER=https://example.invalid KEYORIX_TOKEN=tok
assert_call defaults "secret export --project default --env development --format json"

# --- the secrets reach $GITHUB_ENV when the export succeeds
if grep -q '^A_KEY<<' "$github_env"; then
  ok "defaults: exported secret was written to GITHUB_ENV"
else
  bad "defaults: exported secret missing from GITHUB_ENV: $(cat "$github_env")"
fi

# --- missing required inputs: fail before the CLI is ever asked to export
for missing in server token; do
  if [[ "$missing" = "server" ]]; then
    run_entrypoint missing_server KEYORIX_TOKEN=tok INPUT_PROJECT=payments INPUT_ENVIRONMENT=production
    argv_log="${workdir}/missing_server.argv"
  else
    run_entrypoint missing_token KEYORIX_SERVER=https://example.invalid INPUT_PROJECT=payments INPUT_ENVIRONMENT=production
    argv_log="${workdir}/missing_token.argv"
  fi
  if [[ "$rc" -ne 0 && -z "$(export_call)" ]]; then
    ok "missing ${missing}: action fails (rc=${rc}) and never calls secret export"
  else
    bad "missing ${missing}: rc=${rc}, export call '$(export_call)'"
  fi
done

# --- export failure: the action fails and exports nothing
run_entrypoint export_failure KEYORIX_SERVER=https://example.invalid KEYORIX_TOKEN=tok \
  INPUT_PROJECT=payments INPUT_ENVIRONMENT=production MOCK_KEYORIX_EXPORT_RC=2
if [[ "$rc" -ne 0 && ! -s "$github_env" && -n "$(export_call)" ]]; then
  ok "export failure: action fails (rc=${rc}) and writes nothing to GITHUB_ENV"
else
  bad "export failure: rc=${rc}, GITHUB_ENV: $(cat "$github_env")"
fi

echo
echo "${pass} passed, ${fail} failed"
[[ "$fail" -eq 0 ]]
