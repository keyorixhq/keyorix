# CLI connection and login troubleshooting

For setup see [REMOTE_CLI_SETUP.md](REMOTE_CLI_SETUP.md). The CLI always connects to a
server over HTTPS/HTTP; there is no local mode to fall back to.

## Quick Diagnostics

Start with `keyorix doctor`. It is read-only and checks, in order: the configuration the CLI
would use, that the server answers, the TLS chain and its expiry, version compatibility, clock
skew against the server, that your token is accepted, and the audit chain's integrity. Each
problem comes with the next step:

```bash
keyorix doctor
keyorix doctor -o json    # for scripts; exits non-zero if any check failed
```

For a short look at just the server URL and login state:

```bash
keyorix status        # configured server, logged in or not, version-skew check
```

If `status` cannot reach the server, check the server from the machine the CLI runs on
(`curl --cacert certs/server.crt https://<host>:8080/health`), then the symptoms below.

| Symptom | Cause and fix |
|---|---|
| ``not logged in: no server is configured. Next step: run `keyorix login --server <url>` ...`` | No stored credentials and no `KEYORIX_SERVER` (exit status 3). Run `keyorix login --server <url>`, or set `KEYORIX_SERVER` and `KEYORIX_TOKEN`. |
| `cannot trust the TLS certificate of <url>: ... not trusted ...` (exit status 6; the wording after the colon differs by OS, for example `x509: “localhost” certificate is not trusted` on macOS and `x509: certificate signed by unknown authority` on Linux) | The server's certificate is private or self-signed. Trust it: `keyorix config set ca_file <path-to-server.crt>`, `KEYORIX_CA_FILE`, or `--ca-file`. A config written by `keyorix-server admin init` generates `certs/server.crt`. |
| `cannot trust the TLS certificate of <url> (x509: certificate has expired or is not yet valid ...)` (exit status 6) | The certificate `admin init` generates is valid for 397 days. `keyorix doctor` warns within 30 days of expiry and the server logs a warning when a certificate you supplied is within 30 days; nothing warns a client that never runs `doctor`. Replace the certificate files (same paths); the server picks them up within 30 s, no restart needed. Check with `openssl x509 -in certs/server.crt -noout -dates`. |
| `cannot trust the TLS certificate of <url>: it is not for the host you connected to (...)` (exit status 6) | You are connecting by a name the certificate does not list. Use a listed name, or issue a certificate that includes yours (`server.certificates.names`). |
| `failed to list secrets: HTTP 400` (or any command) against an `http://` URL | The URL says `http://` but the server's port speaks TLS. Use the `https://` URL. The opposite mistake (`https://` to a plain-HTTP server) prints `answers in plain HTTP, but the URL says https`. |
| `connection refused` / timeout | The server is not running, listens on another address (`server.http.host` defaults to `127.0.0.1`), or a firewall is in between. |
| `HTTP 401` | The session expired or was revoked, or the token is wrong. `keyorix login` again; for scripts, mint a new PAT or machine token. |
| `This deployment requires multi-factor authentication` / `HTTP 403` on every command | The account has not enrolled a second factor and `security.require_mfa` is on (the default). `keyorix mfa enroll`, then `keyorix mfa activate` ([QUICK_START.md](../QUICK_START.md#enrol-mfa-required-on-first-login)). |
| `Too many login attempts` (`HTTP 429`) | The per-IP failed-login budget is used up. Wait for the window, or clear it on the server host with the server stopped (like every `admin` command): `keyorix-server admin clear-login-lockout --ip <addr>` ([SELF_HOSTING.md](SELF_HOSTING.md)). |
| An account is locked after failed attempts | `keyorix-server admin clear-login-lockout --user <id or email>` (server stopped), or `POST /api/v1/users/{id}/unlock` as an admin. |
| Locked out of every admin account | [operator/j5-lost-admin.md](operator/j5-lost-admin.md). |
| `HTTP 422` creating a secret with `--environment <id>` | The environment id belongs to a different project. List them: `keyorix project env list --project <id>`. |
| A passkey-only account cannot log in from the CLI | Passkey sign-in is not available yet in the CLI or the web UI. Use an existing personal access token (`KEYORIX_TOKEN`), or ask an administrator to reset the account's second factor (`keyorix mfa-reset`) and enrol an authenticator app. |

`keyorix version` prints the CLI version and the API version it targets; if `status`
reports a version-skew problem, upgrade the older side
([UPGRADING.md](UPGRADING.md)).
