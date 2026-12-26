#!/usr/bin/env bash
# Mock keyorix CLI used by entrypoint_call_line_test.sh: records every invocation's
# argv (one argument per line, a "--" line between invocations) into $MOCK_KEYORIX_ARGV_LOG
# so the test can pin the exact `secret export` call line entrypoint.sh makes. Exits
# with $MOCK_KEYORIX_EXPORT_RC (default 0) on `secret export`, after printing the JSON
# in $MOCK_KEYORIX_EXPORT_JSON (default {"A_KEY":"a-value"}) on stdout.
if [[ "$1" = "--version" ]]; then
  echo "keyorix version mock-1.0.0"
  exit 0
fi
{
  printf '%s\n' "$@"
  echo "--"
} >>"${MOCK_KEYORIX_ARGV_LOG:?}"
if [[ "$1" = "secret" ]] && [[ "$2" = "export" ]]; then
  if [[ "${MOCK_KEYORIX_EXPORT_RC:-0}" -ne 0 ]]; then
    echo "Error: mock export failure" >&2
    exit "$MOCK_KEYORIX_EXPORT_RC"
  fi
  printf '%s' "${MOCK_KEYORIX_EXPORT_JSON:-{\"A_KEY\":\"a-value\"\}}"
  exit 0
fi
echo "mock keyorix: unhandled args: $*" >&2
exit 1
