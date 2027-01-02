#!/usr/bin/env bash
# Offline calibration for scripts/check-security-txt-live.sh: runs it against a
# tiny HTTP server on 127.0.0.1 that this test starts, one route per failure
# mode, and asserts the exit code and the failing line. Needs python3 and curl;
# no network beyond loopback. The server ends itself after 120 s and on
# GET /shutdown, which the exit trap sends.
#
# Usage: scripts/check-security-txt-live-test.sh   (from anywhere)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"
live="$here/check-security-txt-live.sh"

work="$(mktemp -d "${TMPDIR:-/tmp}/kx-sectxt-live-test.XXXXXX")"
port=""
cleanup() {
  [ -z "$port" ] || curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$port/shutdown" || true
  rm -rf "$work"
}
trap cleanup EXIT

die() { echo "FAIL: $1" >&2; exit 1; }

# Fixtures: a good file (Expires 200 days out) and a near-expiry one (10 days out),
# built from the real file so the other fields are real. NOW_EPOCH is the real clock
# here, and the fixtures are relative to it, so the test does not depend on the date.
now="$(date -u +%s)"
stamp() { python3 -I -c 'import sys,datetime as d; print(d.datetime.fromtimestamp(int(sys.argv[1]), d.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"))' "$1"; }
sed -E "s/^Expires:.*/Expires: $(stamp $((now + 200 * 86400)))/" "$repo_root/docs/security/security.txt" >"$work/good.txt"
sed -E "s/^Expires:.*/Expires: $(stamp $((now + 10 * 86400)))/" "$repo_root/docs/security/security.txt" >"$work/near.txt"
grep -q '^Expires: ' "$work/good.txt" || die "fixture has no Expires line (is docs/security/security.txt still RFC 9116?)"

cat >"$work/server.py" <<'PY'
import http.server, sys, time

good, near, real, portfile = sys.argv[1:5]
read = lambda p: open(p, "rb").read()

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, ctype, body, extra=()):
        self.send_response(code)
        if ctype:
            self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        txt = "text/plain; charset=utf-8"
        p = self.path
        if p == "/good":
            self.reply(200, txt, read(good))
        elif p == "/good-upper-type":
            self.reply(200, "Text/Plain; Charset=UTF-8", read(good))
        elif p == "/real":
            self.reply(200, txt, read(real))
        elif p == "/near":
            self.reply(200, txt, read(near))
        elif p == "/wrong-body":
            self.reply(200, txt, read(good) + b"Hiring: https://example.invalid/jobs\n")
        elif p == "/wrong-type":
            self.reply(200, "text/html; charset=utf-8", read(good))
        elif p == "/no-charset":
            self.reply(200, "text/plain", read(good))
        elif p == "/redirect":
            self.reply(302, txt, b"", [("Location", "/good")])
        elif p == "/oversize":
            # honest Content-Length, far above the script's 64 KiB cap
            self.reply(200, txt, b"A" * (256 * 1024))
        elif p == "/oversize-nolength":
            # no Content-Length: the body is delimited by closing the connection
            self.send_response(200)
            self.send_header("Content-Type", txt)
            self.end_headers()
            try:
                for _ in range(64):
                    self.wfile.write(b"A" * 65536)
            except (BrokenPipeError, ConnectionResetError):
                pass
        elif p == "/ctl-headers":
            # ESC sequences in the two header values the script echoes
            self.reply(200, "text/html\x1b[31mCTYPE\x1b[0m", read(good), [("Location", "/x\x1b[2JLOC\x07")])
        elif p == "/shutdown":
            self.reply(200, txt, b"bye\n")
            self.server.done = True
        else:
            self.reply(404, "text/html", b"not found\n")

srv = http.server.HTTPServer(("127.0.0.1", 0), H)
srv.timeout = 1
srv.done = False
open(portfile, "w").write(str(srv.server_address[1]))
deadline = time.time() + 120
while not srv.done and time.time() < deadline:
    srv.handle_request()
PY

python3 -I "$work/server.py" "$work/good.txt" "$work/near.txt" "$repo_root/docs/security/security.txt" "$work/port" &
for _ in $(seq 1 50); do
  [ -s "$work/port" ] && break
  sleep 0.1
done
[ -s "$work/port" ] || die "test server did not start"
port="$(cat "$work/port")"
base="http://127.0.0.1:$port"
echo "test server on $base"

# run_case <name> <want-exit> <path> <fixture> [<must-contain>...]: runs the check, asserts
# the exit code, that every <must-contain> appears in its output, and that no other FAIL
# line appears than the ones named (checks FAIL lines by "FAIL <check>:").
run_case() {
  local name="$1" want="$2" path="$3" fixture="$4"
  shift 4
  local out rc=0
  out="$(SECURITY_TXT="$work/$fixture" "$live" "$base$path" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || die "$name: exit $rc, want $want. Output:
$out"
  local want_fail
  for want_fail in "$@"; do
    grep -q "^FAIL $want_fail" <<<"$out" || die "$name: no 'FAIL $want_fail' line. Output:
$out"
  done
  local nfail
  nfail="$(printf '%s\n' "$out" | grep -c '^FAIL ' || true)"
  [ "$nfail" -eq "$#" ] || die "$name: $nfail FAIL line(s), want exactly $#. Output:
$out"
  echo "ok: $name (exit $rc, failing checks: ${*:-none})"
}

run_case "pass"                0 /good            good.txt
run_case "pass, header case"   0 /good-upper-type good.txt
run_case "wrong body"          1 /wrong-body      good.txt body
run_case "redirect"            1 /redirect        good.txt status redirect
run_case "wrong content-type"  1 /wrong-type      good.txt content-type
run_case "no charset"          1 /no-charset      good.txt content-type
run_case "near expiry"         1 /near            near.txt expires
run_case "not found"           1 /missing         good.txt status content-type

# Same near-expiry file with a lead time of 5 days passes: MIN_DAYS is honoured.
out="$(MIN_DAYS=5 SECURITY_TXT="$work/near.txt" "$live" "$base/near" 2>&1)" || die "MIN_DAYS=5 on a 10-day file failed: $out"
echo "ok: MIN_DAYS=5 passes a file 10 days out"

# The real repository file served as-is passes with the default comparison file (no
# SECURITY_TXT), with the clock pinned to 2026-12-31 so the test does not read the date.
out="$(NOW_EPOCH=1798675200 "$live" "$base/real" 2>&1)" || die "the repository file served as-is should pass with the default comparison file: $out"
echo "ok: docs/security/security.txt served as-is passes with no SECURITY_TXT set"

# Usage errors: exit 2, nothing fetched.
rc=0
out="$("$live" "http://example.invalid/.well-known/security.txt" 2>&1)" || rc=$?
[ "$rc" -eq 2 ] || die "plain http to a non-loopback host: exit $rc, want 2: $out"
echo "ok: http to a non-loopback host is refused (exit 2)"

# Userinfo can make curl fetch another host than the loopback one the scheme check saw:
# http://127.0.0.1:1@example.invalid/x goes to example.invalid:80. Refused, exit 2.
for bad in "http://127.0.0.1:1@example.invalid/x" "http://localhost@example.invalid/x" "https://user:pw@keyorix.com/.well-known/security.txt"; do
  rc=0
  out="$("$live" "$bad" 2>&1)" || rc=$?
  [ "$rc" -eq 2 ] || die "URL with userinfo '$bad': exit $rc, want 2: $out"
  grep -q 'must not contain userinfo' <<<"$out" || die "URL with userinfo '$bad': no userinfo message: $out"
done
echo "ok: a URL with userinfo is refused (exit 2)"

# Oversized responses fail the fetch with a clear message and do not fill TMPDIR,
# with and without a Content-Length header.
for path in /oversize /oversize-nolength; do
  rc=0
  out="$(SECURITY_TXT="$work/good.txt" "$live" "$base$path" 2>&1)" || rc=$?
  [ "$rc" -eq 1 ] || die "$path: exit $rc, want 1: $out"
  grep -q '^FAIL fetch: the response is larger than 65536 bytes' <<<"$out" || die "$path: no oversize message: $out"
done
echo "ok: an oversized body fails the fetch with a clear message (exit 1)"

# Control characters in Location and Content-Type are stripped from the echoed values.
rc=0
out="$(SECURITY_TXT="$work/good.txt" "$live" "$base/ctl-headers" 2>&1)" || rc=$?
[ "$rc" -eq 1 ] || die "control characters in headers: exit $rc, want 1: $out"
grep -q "^FAIL content-type: 'text/html\[31mCTYPE\[0m'" <<<"$out" || die "content-type not echoed stripped: $out"
grep -q "a Location header is present ('/x\[2JLOC')" <<<"$out" || die "location not echoed stripped: $out"
if LC_ALL=C grep -q '[[:cntrl:]]' <<<"$out"; then die "output still contains a control character: $(printf '%s' "$out" | od -c | head -n 20)"; fi
echo "ok: control characters in echoed header values are stripped"

# Connection refused: one FAIL fetch line, exit 1.
rc=0
out="$("$live" "http://127.0.0.1:1/x" 2>&1)" || rc=$?
[ "$rc" -eq 1 ] || die "connection refused: exit $rc, want 1: $out"
grep -q '^FAIL fetch:' <<<"$out" || die "connection refused: no 'FAIL fetch' line: $out"
echo "ok: an unreachable host fails with one fetch line (exit 1)"

# The default URL comes from the doc (https, so it is not fetched here: only resolved).
default_url="$(grep -oE 'https://[^` )]+/\.well-known/security\.txt' "$repo_root/docs/security/security-txt.md" | head -n 1)"
[ "$default_url" = "https://keyorix.com/.well-known/security.txt" ] || die "default URL in docs/security/security-txt.md is '$default_url'"
echo "ok: default URL resolves to $default_url"

echo "check-security-txt-live-test: all cases passed"
