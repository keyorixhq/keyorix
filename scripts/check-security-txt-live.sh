#!/usr/bin/env bash
# Checks the DEPLOYED security.txt from outside: that what keyorix.com serves is
# what docs/security/security.txt says. One fetch, five checks, one line per
# failed check, non-zero exit if any failed:
#
#   status        HTTP 200
#   redirect      no redirect (RFC 9116: the Canonical line must match the URL
#                 the file is fetched from, so a redirect is a failure)
#   content-type  `Content-Type: text/plain; charset=utf-8`
#   body          byte-identical to docs/security/security.txt
#   expires       `Expires` of the served body more than MIN_DAYS (30) ahead
#                 (the same rule scripts/check-security-txt-expiry.sh applies
#                 to the repository file, which stays offline and unchanged)
#
# Usage: scripts/check-security-txt-live.sh [URL]
#   URL              default: the first https://.../.well-known/security.txt in
#                    docs/security/security-txt.md. Must be https, except for a
#                    loopback host (127.0.0.1, localhost, [::1]) so the test can
#                    run against a local server. A URL with userinfo (`@`) is
#                    refused. The download is capped at 64 KiB.
#   MIN_DAYS=30      renewal lead time in days
#   SECURITY_TXT     the repository file to compare with
#                    (default docs/security/security.txt)
#   NOW_EPOCH        override "now" (Unix seconds), for tests only
#
# Exit: 0 all checks passed; 1 at least one check failed or the fetch failed;
# 2 usage or setup error. Failures go to stderr, passes to stdout.
#
# It needs the network, so it is run by hand after a publish (and may be
# scheduled), never on every PR. The sandboxed agent sessions cannot reach
# keyorix.com: the real run is one command for whoever owns the site.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"
doc="$repo_root/docs/security/security-txt.md"
expected="${SECURITY_TXT:-$repo_root/docs/security/security.txt}"
min_days="${MIN_DAYS:-30}"

usage_err() { echo "security.txt live check: $1" >&2; exit 2; }

command -v curl >/dev/null 2>&1 || usage_err "curl is required and not on PATH"
[ -r "$expected" ] || usage_err "cannot read the repository file $expected"

url="${1:-}"
if [ -z "$url" ]; then
  [ -r "$doc" ] || usage_err "no URL given and cannot read $doc for the default"
  url="$(grep -oE 'https://[^` )]+/\.well-known/security\.txt' "$doc" | head -n 1 || true)"
  [ -n "$url" ] || usage_err "no URL given and none found in $doc"
  echo "security.txt live check: no URL given, using the one in docs/security/security-txt.md"
fi

# Userinfo is refused before the scheme check: curl reads the host after the last
# '@', so http://127.0.0.1:1@example.invalid/x would pass the loopback pattern
# below and then fetch example.invalid over plain http.
case "$url" in
  *@*) usage_err "URL must not contain userinfo: $url" ;;
esac

case "$url" in
  https://*) ;;
  http://127.0.0.1[:/]*|http://localhost[:/]*|'http://[::1]'[:/]*) ;;
  *) usage_err "URL must be https (http is accepted only for a loopback host): $url" ;;
esac

work="$(mktemp -d "${TMPDIR:-/tmp}/kx-sectxt-live.XXXXXX")"
trap 'rm -rf "$work"' EXIT

max_bytes=65536
echo "security.txt live check: fetching $url (no redirects followed, 30 s and $max_bytes byte limits)"
rc=0
status="$(curl -sS --max-redirs 0 --connect-timeout 10 --max-time 30 --max-filesize "$max_bytes" \
  -o "$work/body" -D "$work/headers" -w '%{http_code}' "$url" 2>"$work/curl.err")" || rc=$?
if [ "$rc" -ne 0 ]; then
  if [ "$rc" -eq 63 ]; then
    echo "FAIL fetch: the response is larger than $max_bytes bytes (curl exit 63); a security.txt is a few KB, so this is not the file" >&2
  else
    echo "FAIL fetch: curl exit $rc: $(tr -d '\000-\037' <"$work/curl.err")" >&2
  fi
  echo "security.txt live check: FAILED (nothing was fetched, so no other check could run)" >&2
  exit 1
fi

failed=0
fail() { echo "FAIL $1: $2" >&2; failed=$((failed + 1)); }
pass() { echo "ok   $1: $2"; }
skip() { echo "skip $1: $2"; }

# header <name>: value of the last such header in the response, edge blanks and
# control characters stripped (the value is echoed to the terminal on failure, so
# a server must not be able to send escape sequences through it).
header() {
  tr -d '\r' <"$work/headers" | grep -i "^$1:" | tail -n 1 | sed -E 's/^[^:]*:[[:space:]]*//; s/[[:space:]]+$//' | tr -d '\000-\037\177' || true
}

location="$(header location)"

if [ "$status" = "200" ]; then
  pass status "HTTP 200"
else
  fail status "HTTP $status, want 200"
fi

case "$status" in
  3??) fail redirect "HTTP $status to '${location:-<no Location header>}'; the file must be served from $url itself" ;;
  *)
    if [ -n "$location" ]; then
      fail redirect "a Location header is present ('$location')"
    else
      pass redirect "none"
    fi
    ;;
esac

ctype="$(header content-type)"
if [ "$(printf '%s' "$ctype" | tr '[:upper:]' '[:lower:]')" = "text/plain; charset=utf-8" ]; then
  pass content-type "$ctype"
else
  fail content-type "'${ctype:-<none>}', want 'text/plain; charset=utf-8'"
fi

if [ "$status" != "200" ]; then
  skip body "no 200 response to compare"
  skip expires "no 200 response to read"
else
  if cmp -s "$work/body" "$expected"; then
    pass body "byte-identical to ${expected#"$repo_root"/}"
  else
    fail body "served $(wc -c <"$work/body" | tr -d ' ') bytes, differs from ${expected#"$repo_root"/} ($(wc -c <"$expected" | tr -d ' ') bytes)"
  fi

  if out="$(MIN_DAYS="$min_days" "$here/check-security-txt-expiry.sh" "$work/body" 2>&1)"; then
    pass expires "${out#security.txt check: ok: }"
  else
    fail expires "served copy: $(printf '%s' "$out" | tr '\n' ' ' | sed -E 's/^security\.txt check: (FAIL: )?//')"
  fi
fi

if [ "$failed" -gt 0 ]; then
  echo "security.txt live check: FAILED ($failed check(s)) for $url" >&2
  exit 1
fi
echo "security.txt live check: all checks passed for $url"
