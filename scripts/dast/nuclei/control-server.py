#!/usr/bin/env python3
"""control-server.py -- the planted weakness every nuclei pass must find.

scan-nuclei.sh starts this in a throwaway container on the scan network and
adds its URLs to each pass's target list. A pass whose nuclei run does not
report the control is a failed pass, whatever else it found, so a scan that
loaded no templates, could not reach the target, or ran with a dead token
cannot pass as "clean".

Each answer is tied to the real target, so the control goes red for the same
reasons a real scan would go blind:

  GET /.git/config          pass A control. Answers a git config (what the
                            community `git-config` template looks for) only
                            while the target's /health answers 200.
  GET /b/.git/config        pass B control for the ordinary templates, and
  GET /b/items?q=...        for the -dast fuzzing templates. Both forward the
                            request's Authorization header to the target's
                            /api/v1/auth/profile and answer 401 unless that
                            answers 200. With a working token the first
                            answers the git config, the second a MySQL syntax
                            error when q holds a quote (what
                            `sqli-error-based` looks for).

Results against this host are split off by scan-nuclei.sh and written to
results/control/, never to a file create-issues.sh or the intake reads.

Standard library only (the scanner image has python3 and nothing else we can
count on). Never logs request headers: the Authorization header is a live token.

Usage: control-server.py   (env CONTROL_PORT, default 8099; CONTROL_UPSTREAM,
default http://keyorix:8080)
"""

import http.client
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = os.environ.get("CONTROL_UPSTREAM", "http://keyorix:8080").rstrip("/")
_UP = urllib.parse.urlsplit(UPSTREAM)
PORT = int(os.environ.get("CONTROL_PORT", "8099"))

GIT_CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
SQL_ERROR = (
    b"You have an error in your SQL syntax; check the manual that corresponds "
    b"to your MySQL server version for the right syntax to use near ''' at line 1"
)


def upstream_status(path, authorization=None):
    """Status of GET UPSTREAM+path, 0 when the upstream cannot be reached."""
    conn_cls = http.client.HTTPSConnection if _UP.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(_UP.hostname, _UP.port, timeout=5)
    headers = {"Authorization": authorization} if authorization else {}
    try:
        conn.request("GET", _UP.path + path, headers=headers)
        return conn.getresponse().status
    except (http.client.HTTPException, OSError):
        return 0
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "dast-control"
    sys_version = ""

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass  # quiet: the scan sends thousands of requests here

    def reply(self, code, body, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - stdlib name
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/.git/config":
            if upstream_status("/health") == 200:
                return self.reply(200, GIT_CONFIG)
            return self.reply(503, b"target down\n")
        if url.path in ("/b/.git/config", "/b/items"):
            if upstream_status("/api/v1/auth/profile", self.headers.get("Authorization")) != 200:
                return self.reply(401, b'{"error":"unauthorized"}', "application/json")
            if url.path == "/b/.git/config":
                return self.reply(200, GIT_CONFIG)
            q = urllib.parse.parse_qs(url.query).get("q", [""])[0]
            if "'" in q:
                return self.reply(500, SQL_ERROR)
            return self.reply(200, b'{"data":[]}', "application/json")
        if url.path == "/health":
            return self.reply(200, b"ok\n")
        return self.reply(404, b"not found\n")

    do_HEAD = do_GET


if __name__ == "__main__":
    ThreadingHTTPServer(("", PORT), Handler).serve_forever()
