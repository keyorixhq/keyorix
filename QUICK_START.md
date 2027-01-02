# Keyorix — Quick Start

A secrets manager you can run on one machine, in an air-gapped network, or for a
team. This page gets you from a clone to a stored secret. Every `keyorix ...`
command below is checked against the CLI's own flag definitions by
`cli/cmd/quickstart_commands_test.go`; every `keyorix-server admin ...` command is
checked the same way by `server/admin/quickstart_commands_test.go`.

Installing with an AI assistant, or want no secret ever typed or shown? Follow
[INSTALL-WITH-AI.md](INSTALL-WITH-AI.md) instead: the same install, with every
secret generated into a 0600 file (`keyorix-server admin generate-secrets`) and
passed by path.

## Get the binaries

**From a release (no toolchain needed).** Each GitHub release publishes bare
binaries, not tarballs, for `linux` and `darwin` (macOS), each as `amd64` and
`arm64`: `keyorix-server_<os>_<arch>` (API server) and `keyorix_<os>_<arch>` (CLI),
plus `checksums.txt` (signed: `checksums.txt.sig` / `.pem`; download those two next to it
and run the `cosign verify-blob` command in
[SECURITY.md → Verifying a Release](SECURITY.md#verifying-a-release) before you trust the
checksums).
The `-airgap` server variant is Linux only. `install.sh` from the README installs
only the CLI (Linux and macOS). For the server and CLI, pick your platform's suffix
(`darwin_arm64` for Apple silicon, `darwin_amd64` for Intel Macs, `linux_amd64`,
`linux_arm64`):

```bash
V=v0.97.0   # the release you want (any release from v0.96.0 has `admin generate-secrets` and `mfa enroll`)
P=darwin_arm64   # your platform
BASE=https://github.com/keyorixhq/keyorix/releases/download/$V
curl -fsSLO $BASE/keyorix-server_$P
curl -fsSLO $BASE/keyorix_$P
curl -fsSLO $BASE/checksums.txt
curl -fsSLO $BASE/checksums.txt.sig
curl -fsSLO $BASE/checksums.txt.pem
shasum -a 256 -c --ignore-missing checksums.txt   # macOS; on Linux: sha256sum -c --ignore-missing checksums.txt
mv keyorix-server_$P keyorix-server && mv keyorix_$P keyorix
chmod +x keyorix-server keyorix
```

Both checksum lines must say `OK`. The commands below use `./bin/keyorix` and
`./bin/keyorix-server` (the `make build` paths); with the release files in the
current directory, drop the `bin/`: `./keyorix`, `./keyorix-server`.

A release binary is the release's own behaviour: this page tracks `main`, so a
command below can be newer than the release. For example `keyorix mfa enroll`
does not exist in v0.95.3, and the v0.96.3 CLI has no `KEYORIX_PASSWORD_FILE`, `KEYORIX_MFA_CODE`,
`KEYORIX_MFA_CODE_FILE` or `keyorix doctor` (they arrive in v0.97.0, which also refuses the `--mfa-code` flag): with a v0.96.x CLI, type the password
and the code at the prompts, or in a script pipe the password on stdin and pass the one-time code with the `--mfa-code` flag (it is visible in the process list, so prefer the prompt for interactive use).
`keyorix-server --version` (or `keyorix-server admin version`)
prints the version, commit, build date and Go version. The server itself has no
`--config` flag (it reads `KEYORIX_CONFIG_PATH`, else `./keyorix.yaml`; only the
`keyorix-server admin ...` subcommands take `--config`); the CLI has
`keyorix version`.

**From source.**

```bash
make build
```

Produces `./bin/keyorix` (CLI) and `./bin/keyorix-server` (API server).
Go 1.27+ (see `go.mod`) is the only requirement: the SQLite driver is pure Go
(`modernc.org/sqlite`), so no C toolchain is needed and `CGO_ENABLED=0` builds work.

`make build` does **not** include the web UI: the server then logs
`Web UI not bundled in this build; serving API only` and shows a placeholder page
at `/`. To get the UI, build it first (needs Node and `pnpm`) and then build
again:

```bash
make build-ui
make build
```

Everything below works with the CLI alone. The Docker demo (`scripts/demo/up.sh`)
already bundles the UI.

## Initialise the server host

`keyorix-server admin init` writes a config file, and creates the encryption key
directories and an empty database file, on THIS host. Run it once, before
starting the server:

```bash
export KEYORIX_MASTER_PASSWORD='choose-a-strong-passphrase'
./bin/keyorix-server admin init --certificates self-signed --config ./keyorix.yaml
```

`--certificates self-signed` is the simple local path used in this page: it writes
the self-signed `certs/server.crt` described below. A plain `admin init` (no flag,
no terminal) writes the private-ca default instead, which creates no certificate
file and needs a root-key passphrase and an export path before the server starts:
see [docs/getting-started.md](docs/getting-started.md) for that flow.

On a terminal, init ends with the admin recovery key screen (see
[Generate the admin recovery key](#generate-the-admin-recovery-key) below);
finish it before you paste the next lines, or they are read as answers to it.
Then:

```bash
./bin/keyorix-server admin encryption init --config ./keyorix.yaml
./bin/keyorix-server admin migrate --config ./keyorix.yaml
./bin/keyorix-server admin validate --posture --config ./keyorix.yaml   # "No deviations found."
```

The generated config is the secure baseline (ADR-112): TLS on and required, API
rate limiting on, and `/metrics` behind a token. `admin init` generates the files
it needs, all mode `0600`, and never prints their contents:

- `certs/server.crt` and `certs/server.key` (written by `--certificates self-signed`):
  a self-signed TLS certificate for
  `localhost`, this host's name, `127.0.0.1` and `::1`. Replace it with a
  CA-issued certificate (same paths) before other machines connect.
- `secrets/metrics_token`: the bearer token `GET /metrics` requires
  (`Authorization: Bearer <contents>`).

Tell the CLI to trust that certificate. `admin init` prints this exact line with
the absolute path:

```bash
./bin/keyorix config set ca_file "$PWD/certs/server.crt"
```

(`--ca-file <path>` or `KEYORIX_CA_FILE=<path>` do the same for one command or
one shell.)

Only for a throwaway local demo, `admin init --dev` writes the old relaxed config
instead: no TLS, no rate limit, open `/metrics`. Its first line says DEV-ONLY and
`admin validate --posture` reports all three. Never use it on a network.

`admin init` only creates the encryption key *directories* — it does not generate
key material. `admin encryption init` generates the actual KEK/DEK pair; the
server refuses to start without it.

`KEYORIX_MASTER_PASSWORD` is not optional. With the default passphrase provider
the key-encryption key is derived from it plus the on-disk salt, so the server
refuses to start without it. Set it in your shell profile, a systemd unit, or a
secrets file your init system reads — anywhere but a committed file.

Keep `keys/` and the database file together and back them up together. Losing
`keys/kek.salt` means losing every secret in the database; there is no recovery
path, by design.

### Generate the admin recovery key

If every admin account is ever locked out (lost password, lost MFA device), the
only way back in is `keyorix-server admin recover-admin` on this host — and by
default it also requires an admin recovery key. Run on a terminal, `admin init`
already created it as its last step, with the key screen described below (on
PostgreSQL `admin migrate` does, right after it creates the schema). A repeat run
prints `Recovery key: configured (generation N, key id RK-...)` and never
replaces it. Without a terminal neither creates a key, and the next steps say so;
then generate one now, while the server is not running yet:

```bash
./bin/keyorix-server admin recovery-key rotate --config ./keyorix.yaml
```

Run it on a terminal. It shows the 256-bit key once, lets you save a
printable recovery sheet (`s`, for example to a USB stick) or show a QR code
for your password manager (`q`), then clears the screen and asks you to type
one group of the key from your stored copy (`c`). Only then is the key stored;
stopping before that stores nothing. Without a terminal (a script, CI) it
refuses before changing anything and never prints the key to standard output:

```text
Error: recovery-key rotate: no terminal, so the key would land in a log or a pipe. Run it on a terminal, or add --recovery-key-file <path> (a 0600 file outside the data directory) or --recipient <age1pq1...>.
```

Add `--recovery-key-file <path>` to write the recovery sheet to a new file (mode
0600, outside `keys/` and the database directory, never over an existing file;
move it to offline storage and delete it from this host), or `--recipient` to
get the key age-encrypted only. In a container the key is never shown: see
[SELF_HOSTING.md](docs/SELF_HOSTING.md). Keep it:

- offline and apart from this server: your organisation's password manager, or a sealed paper copy in a safe
- air-gapped site: removable media in a safe, two copies in different places
- never in the database backup, git, CI, environment variables, images, or inside this Keyorix

Only a one-way verifier is stored server-side, so a lost key cannot be
recovered: run the command again to replace it (the old key stops working
immediately). It needs the database to itself and refuses while the server is
running — to rotate the key later, stop the server, run it, then start the
server again. `--recipient <age1...>`
delivers it age-encrypted only (`--output <file>` writes that to a 0600 file
instead of stdout); see `docs/design-b2-recover-admin.md` for the design.

## Start the server and bootstrap the admin account

The CLI is REST-only — it always talks to a running `keyorix-server` over the
network, even on a single machine. Start the server, then bootstrap the first
admin account and default workspace with `keyorix system init --server`:

```bash
mkdir -p -m 700 secrets
(umask 077 && openssl rand -hex 32 > secrets/bootstrap_token)
export KEYORIX_BOOTSTRAP_TOKEN_FILE="$PWD/secrets/bootstrap_token"
KEYORIX_CONFIG_PATH=./keyorix.yaml ./bin/keyorix-server &

# The admin password comes from the environment (or, if KEYORIX_ADMIN_PASSWORD
# is unset, an interactive prompt) and the bootstrap token from the 0600 file
# above (the server refuses a token shorter than 32 characters) — never from flags.
read -r -s -p 'Admin password: ' KEYORIX_ADMIN_PASSWORD; echo
export KEYORIX_ADMIN_PASSWORD
./bin/keyorix system init --server https://localhost:8080 \
  --admin-username admin --admin-email admin@keyorix.local
```

> **Why no `--admin-password` / `--password` / `--value` flags?** Anything on a
> command line is visible to other local users (`ps`, `/proc`) and saved in shell
> history, so the CLI refuses a secret given as a flag and tells you the safe form
> (a hidden prompt, a `KEYORIX_*` environment variable or `KEYORIX_*_FILE`, a
> file, or stdin). The examples here use those. A script that cannot be moved yet
> can set `KEYORIX_ALLOW_INSECURE_SECRET_FLAGS=1` to get the old warning instead.

Two things about this command are not obvious from `--help` alone:

- **Pass your own `--admin-email` if you want password-reset mail.** The flag's
  default (`admin@keyorix.local`) is a placeholder that passes the server's email
  validation but has no mailbox. A rejected address is answered `400` and the CLI
  says which flag to fix.
- **Pick a password that meets the policy: at least 16 characters with an
  uppercase letter, a lowercase letter, a digit and a special character, not
  containing the username, email or display name, and not a commonly-used
  password.** Anything shorter fails with `Validation error: password must be at
  least 16 characters, contain a special character (HTTP 400)` (the message lists
  every rule that failed). The one `keyorix-server admin generate-secrets` writes to
  `secrets/admin_password` satisfies all of them;
  `keyorix-server admin check-admin-password --username admin --email <email> < <file>`
  tells you before you start whether a password would be accepted.

`system init --server` is safe to run more than once — it is idempotent: every call
after the first prints `Server at <url> is already initialised.` (the API answers
`already_initialized: true`) and changes nothing. It creates the
admin user, default RBAC roles, and a default workspace (a project with three
seeded environments — development, staging, production — as IDs 1/2/3) in one
call. Without `KEYORIX_BOOTSTRAP_TOKEN` (or `KEYORIX_BOOTSTRAP_TOKEN_FILE`) set
before the server starts, the server generates a random one-time token and logs
only a masked form of it (first 8 and last 4 characters). **That token cannot be
exported or recovered from the log**, so pin your own as shown above, or let
`keyorix-server admin generate-secrets` create `secrets/bootstrap_token` (0600) for
you. If you started the server without one, stop it, set
`KEYORIX_BOOTSTRAP_TOKEN_FILE`, and start it again.

- Health: <https://localhost:8080/health>
- OpenAPI spec: <https://localhost:8080/openapi.yaml> — only when
  `server.http.swagger_enabled: true` in `keyorix.yaml` (otherwise it returns 404)
- Swagger UI: <https://localhost:8080/swagger/> — same setting

The server speaks TLS from the first start, with the certificate
`admin init --certificates self-signed` generated. `curl` needs to be told about it too:
`curl --cacert certs/server.crt https://localhost:8080/health`. A browser shows
a warning for a self-signed certificate until you install a CA-issued one.

`keyorix-server admin validate --posture` reports zero deviations on the
generated config (like every `admin` command it needs the database to itself:
**stop the server first**, run it, then start the server again). A `--dev`
config is the relaxed one: TLS, API rate limiting and the `/metrics` token are
off, so it reports three deviations;
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#hardening-an-older-config-clearing-the-posture-report)
lists the keys that clear them.

**CLI against a TLS server with a private CA or self-signed certificate.** By
default the CLI trusts the OS store only. Name the CA (or the self-signed server
certificate) with `keyorix config set ca_file <path>` (stored with your
credentials), `KEYORIX_CA_FILE=<path>`, or `--ca-file <path>`. The CLI then
trusts exactly that file's certificates, on every platform. `SSL_CERT_FILE`
works on Linux only: on macOS Go verifies through the system keychain and
ignores it. For the bundled Caddy `tls` profile the CA is
`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt`.

What you will see on first start, and what it means:

- **`WARNING: HTTP protocol_versions is set but NOT honored`** appears only if you
  set `server.http.protocol_versions` yourself (the generated config does not).
  Informational: the TLS 1.2 minimum is fixed in code. (A `--dev` config also
  prints cleartext and `trusted_proxies` warnings: TLS is off there.)
- **`Automatic file-permission fixing is on (security.auto_fix_file_permissions ...)`.**
  Informational. The generated config turns the setting on, so it is printed on
  every start. A permission change is reported separately as `[FIXED] <path>`; if
  there is no such line, nothing was changed. Set the option to `false` in
  `keyorix.yaml` to silence it.
- **`WARNING: storage.encryption.dek_path/salt_path are relative to the config file's directory ...`.**
  Informational. The generated config names the key files relative (`keys/dek.key`,
  `keys/kek.salt`), so the server and every `admin` command must be started from the
  directory that holds `keyorix.yaml`; from any other directory they refuse. Put absolute
  paths in `storage.encryption` to remove the dependency and the warning.
- **`storage: opening existing SQLite database ...` several times** from every
  `admin` command. Harmless, including after a brand-new `admin init`.

**PostgreSQL instead of SQLite**, with an empty database and a role that owns it
(from a source checkout, `docker compose up -d postgres` starts one). In a fresh
directory, write a Postgres config, fill in the connection block, then carry on from
`admin encryption init` exactly as in "Initialise the server host":

```bash
export KEYORIX_MASTER_PASSWORD='choose-a-strong-passphrase'
./bin/keyorix-server admin init --storage-type postgres --certificates self-signed --config ./keyorix.yaml
# edit keyorix.yaml: under storage.database uncomment "Option B" and set host, port,
# name, user and ssl_mode (require or verify-full outside a throwaway test)
(umask 077 && printf %s 'the-database-password' > db_password)
export KEYORIX_DB_PASSWORD_FILE="$PWD/db_password"   # or KEYORIX_DB_PASSWORD
./bin/keyorix-server admin init --config ./keyorix.yaml   # finishes: no SQLite file is created
```

Keep `KEYORIX_DB_PASSWORD_FILE` (or `KEYORIX_DB_PASSWORD`) exported for every `admin`
command and for the server itself. `admin validate --posture` reports an unencrypted
database connection (`ssl_mode: disable`) as a deviation.

## Log in

```bash
./bin/keyorix login --server https://localhost:8080 --username admin
# Password: (typed at the no-echo prompt)
```

Stores the session token (and server URL) at the CLI's one credential-file
location: `~/.config/keyorix/credentials.yaml` on Linux,
`~/Library/Application Support/keyorix/credentials.yaml` on macOS (`keyorix login
--help` and `keyorix config --help` name it too, and `keyorix status` prints the path
it reads). Every command below reads it from there; none of them take `--server` again.

The file is **per operating-system user**: its server URL, token and `ca_file` are shared
by every Keyorix install you run as that user, and a second `keyorix login` or
`keyorix config set ca_file` on the same account replaces the first. To keep two installs
apart (a restore rehearsal, a test instance), give the second one its own config
directory: on Linux set `XDG_CONFIG_HOME=<dir>` for every `keyorix` command of that
install (the file is then `<dir>/keyorix/credentials.yaml`); macOS ignores
`XDG_CONFIG_HOME`, so use a separate `HOME` there. `KEYORIX_SERVER` and
`KEYORIX_TOKEN_FILE` override the stored server and token without touching the file.
`keyorix logout` revokes the session and removes the token from this file; the server URL and
`ca_file` stay (v0.96.3 and older deleted the whole file, `ca_file` included: there, run
`keyorix config set ca_file ...` again before the next `login`, #3735).

With no terminal (a script, CI), `login` reads `KEYORIX_PASSWORD` or the file named
by `KEYORIX_PASSWORD_FILE` (a 0600 file; v0.97.0 and later, not in v0.96.3).

`login` asks for things in this order: **password first, then the authenticator code**
(only when the account has MFA on). A script should not pipe both on stdin (the second
line is lost); set `KEYORIX_PASSWORD_FILE` and `KEYORIX_MFA_CODE` (or
`KEYORIX_MFA_CODE_FILE`) instead (v0.97.0 and later; a v0.96.x CLI takes the password on stdin
and the `--mfa-code` flag). `keyorix mfa activate` asks in the opposite order:
**code first, then the account password** (`KEYORIX_MFA_CODE` and
`KEYORIX_PASSWORD[_FILE]` work there too).

To check the connection at any time, run `keyorix status` (server URL, whether you are
logged in, health, version compatibility), or `keyorix doctor` (v0.97.0 and later, not in
v0.96.3) for a read-only checklist (reachability, TLS, version, clock, login,
audit chain) that says what to do about each failure; it exits 1 when a check failed.
On the server host, `keyorix-server admin diagnose` runs the checks
server startup depends on (config parse, encryption-key access, database open,
migration state); like every `admin` command it refuses while the server is
running, so stop the server first.

## Enrol MFA (required on first login)

`security.require_mfa` defaults on (ADR-112): until the admin enrols a second
factor, this session can only reach the enrolment endpoints — every command in
"Use it" below returns `This deployment requires multi-factor authentication`.
Enrol once, right after the first login:

```bash
./bin/keyorix mfa enroll        # prints an otpauth:// URI and a base32 secret (no QR code is drawn)
./bin/keyorix mfa activate      # prompts for the code your authenticator app shows, then your password
```

An authenticator code works once, and `mfa activate` spends the one you typed. **Wait for the
app to show the next code (a new one appears every 30 seconds) before your first `login`**: a
`login` with the code you just activated with is refused with `Code not accepted.`, the
same answer a wrong code gets (followed by how many attempts are left before sign-in is locked).

In a script, `mfa activate` reads the code and then the password from stdin one read at a
time, so two lines piped in at once lose the second (`Error: password is required`, with or
without a trailing newline). Give the password a moment after the code and end it with a
newline: `{ echo "$CODE"; sleep 1; cat secrets/admin_password; echo; } | ./bin/keyorix mfa activate`
(the `--code` and `--password` flags exist too, but are visible to other local users in `ps`).

In the web UI the same step is Profile → Security → Enable (TOTP) or a passkey.

Save the recovery codes `mfa activate` prints — they are shown once. The session
you activated from stays signed in (every *other* session is signed out), so the
commands below work immediately; the next `login` asks for a code after the
password; type the authenticator code there (an unused recovery code works too).
Either is used for that one request: only the session token is stored. For
non-interactive use, log in once and use a personal access token
(`KEYORIX_TOKEN`) instead of scripting the password and code. An account whose
only second factor is a WebAuthn passkey cannot complete a CLI login — sign in
with the web UI and use a personal access token for CLI work.

(To opt out, set `security.require_mfa: false` explicitly in the config.)

## Use it

Secrets live in a project and an environment. `system init --server` already
seeded project `1` with environments `1`/`2`/`3` above, so new secrets can be
created right away:

```bash
./bin/keyorix secret create --name "stripe-api-key" --interactive   # value typed at a hidden prompt (needs a terminal; in a script use --from-file)
./bin/keyorix secret create --name "deploy-key" --from-file ./deploy_key   # relative path; absolute paths and symlinks are refused
./bin/keyorix secret list
./bin/keyorix secret get --id 1               # metadata only
./bin/keyorix secret get --id 1 --show-value  # decrypted value
```

`--from-file` reads a file from the current directory (copy the key there first),
so delete that copy once the secret is stored: `shred -u ./deploy_key` on Linux,
`rm -P ./deploy_key` on macOS, or `rm` on a disk you trust to be encrypted.

New secrets default to project `1`, environment `1`. Create another project for
anything that needs its own environments. Every project gets its **own** three
environments with new IDs (project 2's are 4/5/6, not 1/2/3), and using another
project's environment ID fails with a bare `HTTP 422`, so list them first:

```bash
./bin/keyorix project create --name "my-project"
./bin/keyorix project env list --project 2     # development 4, staging 5, production 6

./bin/keyorix secret create --name "db-password" --interactive \
  --project 2 --environment 6 --description "primary read-write user"

# Or address one by reference instead of ID
./bin/keyorix secret get --ref my-project/production/db-password             # always prints the value
./bin/keyorix secret get --id <id> --show-value                               # by ID, the value needs the flag
```

`secret get --ref` always reads the value, so it counts toward `--max-reads` and is
audited as a `secret.read` event; `secret get --id` without `--show-value` is
metadata only and reads nothing.

Useful on create: `--max-reads N` (burn after N reads), `--expires` (RFC3339),
`--type`, `--description`, `--interactive` (hidden-prompt value) and
`--from-file` (a relative path, or `-` to read the value from stdin: `printf %s "$VALUE" | keyorix secret create ... --from-file -`) — `--value` is refused, since it puts the secret on the command line.

Export everything in a project/environment at once — the same call the
[GitHub Action](integrations/github-action/README.md) makes:

```bash
./bin/keyorix secret export --project 1 --env 1 --format json
```

## Sharing

Shares are granted to a **user or group ID**, not an email address. Before you
can share anything, both you (the owner) and the recipient need an explicit
role in the project the secret lives in — holding the global `admin` role from
bootstrap is not enough:

```bash
# The recipient must exist first (prints a one-time password to relay; a --setup-link
# needs credential_delivery.base_url configured, so this form works on a fresh install)
./bin/keyorix user create --username alice --email alice@keyorix.local --one-time-password
./bin/keyorix rbac assign-role --user admin@keyorix.local --role project_admin --project default
./bin/keyorix rbac assign-role --user alice@keyorix.local --role project_viewer --project default

./bin/keyorix user list                       # find the recipient's ID
./bin/keyorix share create --secret-id 1 --recipient-id 42 --permission read
./bin/keyorix share create --secret-id 1 --recipient-id 7 --is-group --ttl 24h
./bin/keyorix share list --secret-id 1
```

Skipping the two `rbac assign-role` lines and going straight to `share create`
is refused with the reason: the owner (or the recipient) is not a member of
the secret's project. A share only applies to project members, and for them
it can lift access on that one secret: a `project_viewer` shared with `write`
can update its value and metadata and rotate it (nothing else: suspend, move,
expiry changes and the like still need a project role), and revoking the share
takes exactly that away again. See
[the sharing guide](docs/SECRET_SHARING_USER_GUIDE.md#how-a-share-combines-with-a-project-role).

`--ttl` (a Go duration) and `--expires` (RFC3339) are mutually exclusive; either
makes the share time-bound, which is usually what you want for access granted
during an incident.

### A share does not override the recipient's role

Access to a secret is the **union** of every way the user has it: owner, a direct
share, a group share, a per-secret ACL, or a role on the secret's project. A share
adds a path; revoking it removes only that path.

Because the recipient must already hold a role in the project to receive a share
(above), a recipient with `project_viewer` can read every secret in the project
through that role. So `share revoke` removes the share record — `share list` and
the audit log (event `share_revoked`; `keyorix audit search --action share_revoked`) show it — but **alice keeps read access** until her
role is removed too (`rbac remove-role`). A `write` share does lift a
`project_viewer` on that one secret (update and rotate, as described above), and
revoking it takes exactly that away again; her role's read stays.

To demonstrate access actually disappearing, remove the role:

```bash
./bin/keyorix rbac remove-role --user alice@keyorix.local --role project_viewer --project default
```

`secret access --id 1` lists each user's effective level, including access that
comes from a role, with a GRANTS column naming every grant they hold.

## Giving a machine (CI/app) access

```bash
./bin/keyorix machine create --name my-ci-app --project default --type ci
```

Issuing that machine a bearer token takes one more command. `--name` is the
token's label (required), not the identity's name; `--output-file` writes the
token to a new 0600 file instead of your terminal (see
[`docs/operator/demo.md`](docs/operator/demo.md) step 5 for the full worked
example):

```bash
./bin/keyorix machine token issue my-ci-app --project default --name quickstart --output-file ./ci.token
```

Grant it access to a project with `machine grant-role`:

```bash
./bin/keyorix machine grant-role my-ci-app --project default --role project_viewer
```

The machine's token can now read secrets in that project with the granted
role's permissions. Revoke just the role grant (leaving the machine identity
itself intact) with `machine revoke-role`, or list what it currently holds
with `machine roles`:

```bash
./bin/keyorix machine roles my-ci-app --project default
./bin/keyorix machine revoke-role my-ci-app --project default --role project_viewer
```

See [`docs/operator/demo.md`](docs/operator/demo.md) for the full worked
example including revocation.

## Back up and restore

A backup is one archive holding the database **and** the encryption keys; neither
is usable alone. With SQLite the database must be to itself: stop the server, back
up, start it again (beside a live server the command is refused). On Postgres
the same command runs beside the live server.

```bash
export KEYORIX_MASTER_PASSWORD='choose-a-strong-passphrase'   # the same one as at init
./bin/keyorix-server admin backup --output ./keyorix-backup.tar.gz --config ./keyorix.yaml
```

Keep the archive off this host and record `KEYORIX_MASTER_PASSWORD` separately: the
archive cannot be unwrapped without it. To restore, use an **empty** directory (or, on
Postgres, an empty database) with the same `keyorix.yaml`, `certs/` and `secrets/`
copied in, but **not** `keys/`: restore installs the key files from the archive.
The server must not be running there. On Postgres also have the database password file
(`KEYORIX_DB_PASSWORD_FILE`, exported as for every `admin` command; it is not in `secrets/`
if you followed the Postgres block above), the CA file the connection names
(`ssl_root_cert` or `sslrootcert=`, if the config has one) and a config whose
`storage.database` names the empty database.

```bash
chmod 600 ./keyorix-backup.tar.gz
export KEYORIX_MASTER_PASSWORD='choose-a-strong-passphrase'
./bin/keyorix-server admin restore --input ./keyorix-backup.tar.gz --config ./keyorix.yaml
# last line: verify-audit on the restored database: VALID
```

Start the server from that directory; `login` (with the authenticator code) and
`secret get --id 1 --show-value` then work as before, and `keyorix audit verify`
reports `Audit chain: VALID`. Two installs on one machine need different `server.http.port`
values in their configs and, for the CLI, separate credentials (see "Log in"). The
full procedure, including Docker Compose, the Postgres snapshot details, rollback and
SQLite-to-Postgres moves, is [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md#5-backup-and-restore).

## Known gaps

- **Sharing requires an explicit project role on both owner and recipient**
  (see "Sharing" above) — holding the global `admin` role is not enough. The
  refusal says which of the two is missing.

## What else is there

`./bin/keyorix --help` lists every command group. Beyond secrets and sharing,
the ones people reach for first are `rbac`, `project`, `user`, `group`, `audit`,
`rotation`, and `machine` (machine identities for CI). Host-side operations —
encryption key rotation, config/database maintenance — are
`keyorix-server admin --help`, not the CLI: see
[`docs/cli-migration.md`](docs/cli-migration.md) for the full old-command ->
new-command table.

- **Configuration reference:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)
- **Deployment:** [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md) (Docker Compose
  + Postgres, TLS, backup/restore, upgrades), and `server/config/production.yaml`
  as a starting config
- **API:** [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md)
- **Security model:** [`docs/SECURITY.md`](docs/SECURITY.md)
- **Migrating from the old CLI:** [`docs/cli-migration.md`](docs/cli-migration.md)

The CLI speaks five languages (de, en, es, fr, ru); set `locale.language`.

If something here does not work as written, that is a bug in this page and worth
an issue — the commands are meant to be copy-pasteable.
