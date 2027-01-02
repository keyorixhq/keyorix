# Self-Hosting Keyorix

Keyorix runs entirely on your own infrastructure — no cloud dependency, no
outbound telemetry. This guide covers a Docker Compose deployment (web UI + API
server + PostgreSQL), the production concerns that actually matter (encryption
keys, backups, upgrades, TLS), and how to recover.

If the server refuses to start (a configuration error, a key-file permission, a schema
epoch newer than the binary, a lock held by another process), the message and the fix
are in [operator/startup-refusals.md](operator/startup-refusals.md).

The stack is three containers:

| Service    | Image                              | Purpose                                  |
|------------|------------------------------------|------------------------------------------|
| `web`      | `ghcr.io/keyorixhq/keyorix-web`    | nginx serving the SPA; reverse-proxies `/api/`, `/auth/`, `/system/` to the API |
| `backend`  | `ghcr.io/keyorixhq/keyorix-server` | the Keyorix API server (Go, single binary) |
| `postgres` | `postgres:15-alpine`               | the encrypted data store                 |

## 1. Prerequisites

- Docker Engine 24+ and the Compose plugin (`docker compose version`).
- A Linux host. The secrets layout in §3 (group-readable files, `KEYORIX_SECRETS_GID`)
  is for Linux; Docker Desktop maps file ownership differently.
- **A network.** The Compose path pulls `ghcr.io/keyorixhq/keyorix-*`, `postgres:15-alpine`
  and `caddy:2-alpine` and clones from github.com, and the `tls` profile's automatic
  certificate (ACME) needs ports 80 and 443 reachable from the internet. The server itself
  makes no outbound call. On a host with no network use the single binary instead, see
  [AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md); the Compose path is not covered offline
  (no runbook describes `docker save` / `docker load` of these images yet).

## 2. Quick start

```sh
git clone --branch v0.97.0 https://github.com/keyorixhq/keyorix.git   # a release tag: main can be ahead of the published images
cd keyorix
cp .env.example .env
./scripts/selfhost/init-secrets.sh     # generates ./secrets/* and records KEYORIX_SECRETS_GID in .env
sudo chown root:"$(id -g)" secrets/*   # the server trusts only secret files owned by root (§3); the script prints this line
docker compose up -d
```

Open **http://localhost:8088** and log in as `admin` with the password in
`./secrets/admin_password`. That's it. Without the `chown` the backend restarts in a
loop and its log names each file and its owner uid (see "Why a group id" in §3).

> Building from source instead of pulling published images: edit
> `docker-compose.yml` and swap the `backend` service's `image:` for the
> commented-out `build:` block (the `web` image is still pulled). The first
> `docker compose build backend` and the image pulls take a few minutes, and
> nothing is printed while the backend runs first-boot migrations and key
> derivation (`KEYORIX_READY_TIMEOUT`, below, bounds the wait).

**First boot check.** With `KEYORIX_ADMIN_PASSWORD_FILE` + `KEYORIX_BOOTSTRAP_TOKEN_FILE` set
(the shipped compose file does) the backend creates the admin by calling `/system/init` as soon as the server
answers `GET /health`. The entrypoint waits for that for up to
`KEYORIX_READY_TIMEOUT` seconds (default 180, so a slow first boot on a loaded
host is fine), then retries the bootstrap call up to `KEYORIX_BOOTSTRAP_ATTEMPTS`
times (default 10, 3 s apart). It fails loudly: if the admin still cannot be
created, the entrypoint logs `ERROR: admin bootstrap did not complete ...`, stops
the server and exits non-zero, so the backend restarts instead of sitting
"healthy" with no usable login. On success the log shows `Server is ready after
Ns`, `Bootstrapping admin user` and `Admin bootstrap complete.` in
`docker compose logs backend`. If you see the `ERROR:` lines instead, check that
`./secrets/bootstrap_token` exists and is the one the backend reads, then fix it and run
`docker compose up -d` again (or create the admin by hand with
`keyorix system init --server http://localhost:8088 --admin-username admin --admin-email admin@keyorix.local`
with `KEYORIX_BOOTSTRAP_TOKEN_FILE=./secrets/bootstrap_token` exported in your shell: the CLI reads the token
from the file and prompts for the admin password; neither goes on the command line).
`docker compose ps` shows `web` as `healthy`: its healthcheck probes
`127.0.0.1` (busybox resolves `localhost` to IPv6 first and nginx listens on IPv4
only). `GET /health` on the web port asks the backend's `/health` and answers by
status only: `200` (`healthy`) when the backend answers 2xx, `503` (`unavailable`)
otherwise, so `web` (and a load balancer probing that port) turns unhealthy when
the backend is down. The backend's own response body is not passed through, so
backend health detail does not leave through the web container. `GET /nginx-health`
is a static `200` for the web container alone. A load balancer must probe `/health`
(or `/readyz`, which answers the same way from the backend's readiness check:
database reachable) on the public port, never `/nginx-health`, which stays `200` while
the backend is down.

**Using the CLI against the stack.** The backend's port is not published; the
CLI talks to it through the web container's proxy:
`keyorix login --server http://localhost:8088 --username admin` (and
`--server https://<KEYORIX_DOMAIN>` with the `tls` profile). The first admin
login is confined to MFA enrolment, as in [QUICK_START.md](../QUICK_START.md#enrol-mfa-required-on-first-login).

**Generate your admin recovery key now, before you need it.** If every admin
account is ever locked out (lost password, lost MFA device), the only way back
in is `keyorix-server admin recover-admin` on the server host — and by
default it also requires this key. Setting
`security.recover_admin.insecure_keyless_admin_recovery: true` in the server config
opts out; that is a less-secure choice documented in `configs/keyorix.yaml.tpl`, not the
default. No key exists until you generate one: `admin init` and `admin migrate`
create it only on a terminal, and the compose entrypoint and the Helm hook have
none. Like every `keyorix-server admin`
command except a Postgres backup, it needs the database to itself — it holds
the exclusive admin lock for the whole rotation, so a concurrent
`recover-admin` can never see a half-rotated key, and it refuses while the
server is running. Stop `backend`, run it in a throwaway container with a
host directory mounted at `/recovery` (for example on a USB stick; it must be
writable by the container user, uid 1001), and start `backend` again when it
has finished (the server is down until then):

```sh
docker compose stop backend
docker compose run --rm -v /media/usb/keyorix:/recovery backend ./keyorix-server admin recovery-key rotate
docker compose start backend
```

What a container prints goes to the container log, so in a container (Docker,
Podman or a Kubernetes pod) the command never shows the 256-bit key or its QR
code. It shows the key id and the storage rules, and asks you to save the
recovery sheet (`s`): give a path under `/recovery/`. A path inside the
container, a relative one included, is refused: the container and everything in
it is deleted when the command ends. The sheet is written with mode 0600 and
read back. Then `c` asks you to type one group of the key from the sheet, and
only after that is the key stored. Stopping before that (Ctrl-C, end of input,
three wrong groups, 15 minutes without input) stores nothing and deletes the
sheet; the previous key, if any, keeps working.

Keep it:

- offline and apart from this server: your organisation's password manager, or a sealed paper copy in a safe
- air-gapped site: removable media in a safe, two copies in different places
- never in the database backup, git, CI, environment variables, images, or inside this Keyorix

Run it with a terminal (no `-T`, no piped input): without one, `rotate` refuses
before changing anything (`no terminal, so the key would land in a log or a pipe`)
and never prints the key. Without a terminal, add `--recovery-key-file /recovery/<name>`
(the plaintext sheet, mode 0600, on the mounted directory) or `--recipient <age1pq1...>`
(the key is then delivered only age-encrypted, to stdout or to the `--output` file). Losing the key means running the
command again (which invalidates the old key). See
`docs/design-b2-recover-admin.md` for the full design.

`recover-admin` leaves a deliberate block alone: an account that is `suspended` (an admin's
security action) or `deprovisioned` (an identity-provider deactivation) is refused unless you
pass `--force-unsuspend`, and the audit event and the admin notification then record the state
that was lifted. An account whose `account_state` is a value Keyorix does not recognise (login
already fails closed on it) is refused the same way, with a message that says so.

**"Too many login attempts" (HTTP 429).** Each IP address gets
`LoginMaxAttempts` (10) *failed* login attempts per 15 minutes, shared by the
password, TOTP, passkey and refresh endpoints; successful logins do not count
(#2936), and an MFA or passkey login counts once however many requests it
takes. The count lives in the database, so restarting the server does not
reset it. To lift it early for one address, or to clear one account's
failed-login lockout, use the audited host-side command (it needs the database
to itself, like every admin command):

```sh
docker compose stop backend
docker compose run --rm backend ./keyorix-server admin clear-login-lockout --ip 203.0.113.9
docker compose run --rm backend ./keyorix-server admin clear-login-lockout --user alice@example.com
docker compose start backend
```

Each run writes an `admin.login_lockout_cleared` audit event naming what it
is about to clear, before it clears anything: if the audit write fails, nothing
is cleared and the command fails. If the clear itself then fails, an
`admin.login_lockout_clear_failed` event follows. An admin who can still log in can unlock an account online instead
(`POST /api/v1/users/{id}/unlock`).

## 3. Configuration (`.env` and `./secrets`)

Credentials are **Docker secrets files** under `./secrets` (or `$KEYORIX_SECRETS_DIR`),
not environment variables: they never appear in `docker inspect` or in a container's
process environment. There are **no baked-in default passwords**; the stack refuses to
start if `./scripts/selfhost/init-secrets.sh` has not been run. The script generates
strong values, never overwrites an existing file, and never prints a value.

| File in `./secrets`  | Read through | Notes |
|----------------------|--------------|-------|
| `db_password`        | `KEYORIX_DB_PASSWORD_FILE`, `POSTGRES_PASSWORD_FILE` | PostgreSQL password (shared by `postgres` and `backend`). |
| `master_password`    | `KEYORIX_MASTER_PASSWORD_FILE` | Passphrase the encryption KEK is derived from. **See the warning below.** |
| `admin_password`     | `KEYORIX_ADMIN_PASSWORD_FILE` | The first admin is created on first boot (idempotent). To initialise manually with `keyorix-server admin init` instead, delete the `KEYORIX_ADMIN_PASSWORD_FILE` and `KEYORIX_BOOTSTRAP_TOKEN_FILE` lines from the `backend` service. |
| `bootstrap_token`    | `KEYORIX_BOOTSTRAP_TOKEN_FILE` | `/system/init` always requires a matching bootstrap token; the admin bootstrap needs both. Setting the admin password file without this makes the backend exit at startup with an `ERROR:` message. |
| `postgres_tls.crt`, `postgres_tls.key` | `postgres`: `ssl_cert_file` and (copied to the container's RAM `/tmp`, 0600) `ssl_key_file`; `backend`: `storage.database.ssl_root_cert` | The bundled PostgreSQL serves TLS and the server connects with `ssl_mode: verify-full`, trusting this one self-signed certificate (named `postgres`, valid ~10 years; needs `openssl` on the host). `docker compose up` fails if the pair is missing. Rotate: delete both files, re-run `init-secrets.sh`, `docker compose up -d --force-recreate postgres backend`. See "PostgreSQL TLS" in CONFIGURATION.md. |

Non-secret settings stay in `.env`: `KEYORIX_ADMIN_USERNAME` (default `admin`),
`KEYORIX_ADMIN_EMAIL` (default `admin@keyorix.local`), `KEYORIX_DOMAIN`, and
`KEYORIX_SECRETS_GID` (written by `init-secrets.sh`).

**Why a group id.** Compose bind-mounts a file secret as-is and ignores its
`uid`/`gid`/`mode` (it warns "not supported"), so a `0600` file on the host would be
unreadable by the containers' non-root users. `init-secrets.sh` writes the files
`0640` with your primary group and records that gid as `KEYORIX_SECRETS_GID`; the
`postgres` and `backend` containers join that group. Nothing is world-readable. The
server's secret-file check also asks who owns each file (#3393): only root or the
server's own uid is trusted, because the owner can rewrite the file. So, after running
the script as a regular user, hand the files to root, keeping your group:

```sh
sudo chown root:<your gid> secrets/*
```

The script prints this command with your gid filled in. Until you run it, the backend
refuses to start and names each file and its owner uid. If your uid is `1001` (the uid
the server container runs as), the script refuses outright: the server would also
refuse a group-readable file it owns. Docker Desktop (macOS/Windows) maps file
ownership differently; this layout is for Linux hosts.

**Upgrading an install that keeps its passwords in `.env`:**

```sh
./scripts/selfhost/init-secrets.sh --from-env .env   # copies the four values byte for byte
# then delete KEYORIX_DB_PASSWORD, KEYORIX_MASTER_PASSWORD, KEYORIX_ADMIN_PASSWORD and
# KEYORIX_BOOTSTRAP_TOKEN from .env, and:
docker compose up -d
```

The master password and the database password are copied unchanged, which is what keeps
your stored secrets decryptable and the existing `postgres_data` volume working.

**Secrets as files, in general.** The server accepts any of its secrets as a file:
set `KEYORIX_<NAME>_FILE` to a path (Docker secrets mount under `/run/secrets/`, a
Kubernetes Secret volume wherever you mount it). Setting both `X` and `X_FILE` is a
startup error, not a precedence rule, and an unreadable or empty file stops the server.
The master-password file must be `0600`/`0400` (or a `0440` mount owned by root in a
group the container holds -- Kubernetes `fsGroup`, Docker `group_add`) and owned by the
server's user or root; anything else is refused. The container entrypoint passes `X_FILE` through to the server
unchanged and never exports a value it read from a file. Details and the full list of
supported variables: [CONFIGURATION.md](CONFIGURATION.md#secrets-from-files-name_file).

Server configuration (storage, encryption paths, ports) lives in
`keyorix.docker.yaml`, mounted read-only into the `backend` container. The full,
annotated reference is `configs/keyorix.yaml.tpl`.

**PgBouncer in front of PostgreSQL.** Point `storage.database.host`/`port` in
`keyorix.docker.yaml` at PgBouncer and set `storage.database.pooler`
(`pgbouncer-session` or `pgbouncer-transaction`). Transaction mode needs PgBouncer
settings as well, and a server that is behind transaction pooling without the setting
refuses to start: see [postgresql-poolers.md](postgresql-poolers.md).

## 4. ⚠️ The master password and encryption keys — read this

Secrets are encrypted with a Data Encryption Key (DEK) that is itself wrapped by
a Key Encryption Key (KEK) **derived from `KEYORIX_MASTER_PASSWORD`**. The wrapped
DEK and the KEK salt live on the `keyorix_keys` Docker volume.

Two ways to permanently lose every stored secret:

1. **Changing `KEYORIX_MASTER_PASSWORD`** after first boot. The KEK no longer
   derives, the DEK can't be unwrapped. (To rotate it intentionally, use
   `keyorix-server admin encryption rotate-kek` — never by editing `.env`.)
2. **Losing the `keyorix_keys` volume.** Back it up (next section).

The files on `keyorix_keys` and `keyorix_tls` belong to the server's uid (`1001`): the
volumes are created from the image's `/app/keys` and `/app/tls`, which are owned by that
uid, and the server writes the files itself. The server refuses (or, with
`security.enable_file_permission_check` off, warns about) a key file owned by any other
account except root (#3410), because the owner could replace it. If you copied key files in
by hand and the server names a file and an owner uid, give the files back to the server's
uid, with the backend stopped:

```sh
docker compose run --rm --no-deps --user 0 --cap-add CHOWN --entrypoint chown backend -R 1001:1001 /app/keys /app/tls
```

### DEK rotation procedure

To generate a new Data Encryption Key and re-encrypt every secret in the database:

```sh
# 1. Stop the server (rotation acquires an exclusive lock; it refuses if the
#    server process is running and holding the key lock).
docker compose stop backend

# 2. Preview what will be re-encrypted — no changes made, no --confirm needed.
docker compose run --rm backend ./keyorix-server admin encryption rotate --dry-run

# 3. Perform the rotation.  --confirm is required (acknowledges write-lock).
docker compose run --rm backend ./keyorix-server admin encryption rotate --confirm

# 4. Restart the server.
docker compose start backend
```

The rotation re-encrypts every DEK-encrypted row (for example secret versions, MFA secrets,
dynamic-secret configs and leases, notification channels, and any legacy API-token,
API-client-secret or password-reset rows left from before those were hashed) in a
single transaction. Session, personal-access, machine and setup/reset-link tokens
are stored as SHA-256 hashes, not encrypted, so a rotation has nothing to
re-encrypt for them.  If the server crashes mid-sweep, the orphaned pending key
file is detected and cleaned up automatically on the next `--confirm` run.
Back up the `keyorix_keys` volume after a successful rotation.

**There is no command that undoes a rotation.** `admin encryption` has no reverse subcommand
and `rotate` takes only `--confirm` and `--dry-run`. The way back is `admin backup` taken
*before* the rotation, restored with `admin restore` (every write made since the archive is
lost), so take that backup first; otherwise roll forward by rotating again. See
[operator/key-rotation-runbook.md](operator/key-rotation-runbook.md) §6 "Rollback".

With several server replicas on one PostgreSQL database, stop all of them, and
copy the new key files to every replica before starting it: a replica with the
old `dek.key` refuses to start. See [`operator/j6-key-rotation.md`](operator/j6-key-rotation.md)
("Several server replicas").

Store `KEYORIX_MASTER_PASSWORD` in your own password manager / secret store. It is
not recoverable from the system.

## 5. Backup and restore

A complete backup is **two** things — the database *and* the encryption keys.
Neither alone is sufficient: the DB without the keys is unreadable ciphertext;
the keys without the DB are useless.

`keyorix-server admin backup --output <path>` / `admin restore --input <path>`
bundle both into one archive, on **either** storage backend — SQLite or
Postgres. Unlike a raw `pg_dump`/SQLite-file copy, the archive is
authenticated (its manifest is HMAC-signed with a KEK-derived key,
`docs/design-b3-backup-v2.md` §5, and `admin restore` checks the signature
before writing anything), and `admin restore` also runs `admin verify-audit`
automatically against the restored database and fails if it reports the audit
chain BROKEN. Also record
`KEYORIX_MASTER_PASSWORD` separately (it is required to derive the KEK that
unwraps the backed-up DEK).

**Shamir shares are not in the archive.** With `key_provider.type: shamir`,
`admin backup` leaves the `shamir_share_files` out, so a stolen archive alone
cannot rebuild the KEK. The share holders keep the shares, and their own copies
of them, apart from the backups. `admin restore` needs every configured share
file at its path on the target host and refuses before changing anything when
one is missing or empty. Archives taken before this change do carry the share
files: treat them as key material (`docs/upgrading.d/shamir-shares-not-in-backups.md`).

**Backup** (run inside the `backend` container, against whichever storage
this stack is configured for):

```sh
docker compose exec -T backend ./keyorix-server admin backup --output /tmp/backup.tar.gz
# /tmp in the container is a tmpfs, which `docker compose cp` cannot read: stream the file out instead
(umask 077; docker compose exec -T backend cat /tmp/backup.tar.gz > ./keyorix-backup-$(date +%F).tar.gz)
docker compose exec -T backend rm /tmp/backup.tar.gz
```

The archive is streamed out with `exec ... cat`. `docker compose cp` cannot do this:
`/tmp` in the `backend` service is a tmpfs, which `docker cp` does not see (`Could not
find the file /tmp/backup.tar.gz in container`). That tmpfs is capped at 64 MiB
(`size=64m`); raise it for a larger archive. Verified on the e2e VM with the 0.96.1
images ([operator/upgrade-rollback.md](operator/upgrade-rollback.md)).

> **Version note.** The live (beside-the-server) Postgres backup below is not in
> the published images before `0.96.0` (the shipped `docker-compose.yml` pins a newer image): there the same
> command fails with `failed to acquire the encryption key lock (another process
> is using it)`. With those older images (a stack still pinned to them) stop `backend` first and use
> `docker compose run --rm -v "$PWD/backups:/out" backend ./keyorix-server admin backup --output /out/keyorix-backup.tar.gz`
> (`mkdir -m 700 backups` and `sudo chown 1001 backups` first: the container user is uid 1001,
> and the archive holds the database and the wrapped key files, so keep it owner-only).

On a binary install (no Docker), run the same commands directly:
`keyorix-server admin backup --output <path> --config keyorix.yaml`, and
`admin restore --input <path> --config keyorix.yaml` on the replacement host, with
`KEYORIX_MASTER_PASSWORD` and `KEYORIX_DB_PASSWORD` (or their `_FILE` forms) set for
**every** command, as for the server itself. The replacement host needs the config,
the certificates and the secrets files, not `keys/`: restore installs the key files
from the archive (with the `shamir` provider, the share holders put the share files
in place first). Server stopped is only required for restore (and for
`admin audit export-checkpoint`, `admin verify-audit`, `admin validate` and
`--exclusive`): `admin validate --posture` beside a live server is refused like those
(`a Keyorix server (or another admin command) appears to be using this database`).
That includes the posture check the stale-staging-file paragraph below points at: it
cannot be polled from a monitor while the server runs.

On Postgres, this reads through a single `REPEATABLE READ` snapshot
transaction by default — every table sees the identical point-in-time view,
without taking the database offline, so it runs beside the live `backend`
exactly as shown. The key files are read under the key-rotation read lock
(no `rotate`/`rotate-kek`/`migrate-provider` can change them, or re-encrypt
rows, until the backup's reads are done) and re-checked afterwards; if a key
rotation is in progress or the key files changed mid-backup, the command
fails and leaves no archive — retry it. Pass `--exclusive` instead to take
the same host-level exclusive lock a SQLite backup always holds, if you'd
rather trade availability for that stronger guarantee: that needs the
database to itself, so stop the `backend` service first and use
`docker compose run --rm backend ...` as for restore below.

On **SQLite** (single binary, `QUICK_START.md`), a backup always needs the
database to itself: stop the server, run `keyorix-server admin backup
--output <path>`, start it again. A backup beside a live SQLite server is
refused rather than taken inconsistently.

**When `admin backup` is refused.** A backup either restores and decrypts, or is
refused with a non-zero exit, no archive written and no key file changed:

- *A key rotation is running or was interrupted (found `<file>.pending`)*
  ([message and fix](operator/startup-refusals.md#admin-backup-refused-a-key-rotation-staging-file-is-present)): wait for
  a running rotation, otherwise start the server once so boot recovery finishes
  it, then back up. Never delete a DEK's `.pending` file: it can be the only copy
  of the new DEK. A `kek.salt.pending` that is still there after a server start
  succeeded is unused (the start proved the active key set opens without it, and
  its log says the file can be deleted): with the server stopped, run
  `keyorix-server admin encryption clear-stale-salt-pending` (`--dry-run` first to
  see its decision). It removes the file only when no DEK staging file is present,
  no `rotate-kek` is running and the active key set opens with the current
  passphrase without it, records the removal as an
  `admin.encryption.clear_stale_salt_pending` audit event, and refuses otherwise
  with nothing changed; then back up. Each refused backup is also recorded as an
  `admin.backup_refused` audit event when the database can be opened without
  changing anything (with the server stopped on SQLite, and only when the database
  is already at this binary's schema, so a refused backup never migrates it).
  Until then `admin validate --posture` reports `backups are refused: key-rotation staging
  file present` and exits non-zero, so a cron'd backup that stops is visible there.
  The refused backup itself exits with status **4** (every other failure exits 1)
  and prints one stderr line a cron wrapper can match:
  `keyorix-backup-refused reason=key-rotation-staging-file exit_code=4 files="<files>"`.
  The running server reports the same state in `GET /api/v1/system/info` as
  `security.backup_refused` (for `system.write` callers, same `reason`; see
  [operator/j6-key-rotation.md](operator/j6-key-rotation.md)), so a monitor can alert
  on it without the cron job's output.
- *A DEK rotation committed its re-encryption sweep, but this key directory holds a
  different `dek.key`* (Postgres, several key directories, `key_dir_lock: database`;
  [message and fix](operator/startup-refusals.md#other-restore-and-backup-refusals--from-code)):
  another key directory rotated the DEK and its new key set has not reached this
  one. Finish the rotation in the key directory that holds `dek.key.pending`,
  distribute the new key set to every replica
  ([multi-replica-keys.md](multi-replica-keys.md), crash table), then back up.

**Restore** (with the *same* `KEYORIX_MASTER_PASSWORD` and the same storage
config the backup was taken from). `admin restore` always takes this
database's own exclusive lock and refuses if a live server already holds it
— stop the `backend` service first, and run restore via `docker compose run`
(a fresh, throwaway container) rather than `exec` (which needs an already-
running one). The throwaway container has its own filesystem, so mount the
archive into it with `-v` (a `docker compose cp` into the stopped `backend`
container is not visible to `run`, and fails outright after `down -v` because
no container exists). The container user is uid 1001: the archive must be
readable by it: give it to that user (`chown 1001`) and keep the mode owner-only
(`chmod 600`) — the archive holds the database and the wrapped key files, so it
must not be group- or world-readable.

```sh
docker compose stop backend            # (no-op on a freshly wiped host)
chmod 600 ./keyorix-backup-YYYY-MM-DD.tar.gz
sudo chown 1001 ./keyorix-backup-YYYY-MM-DD.tar.gz   # after chmod: once it is owned by 1001 you can no longer chmod it
docker compose run --rm -v "$PWD/keyorix-backup-YYYY-MM-DD.tar.gz:/tmp/backup.tar.gz:ro" \
  backend ./keyorix-server admin restore --input /tmp/backup.tar.gz
docker compose up -d
```

`run` starts `postgres` for you and `restore` migrates and loads the empty
database and the (also empty) `keyorix_keys` volume, then runs `verify-audit`
(`verify-audit on the restored database: VALID`). A one-off `run` skips the
entrypoint's first-boot file generation, so on a wiped host the TLS files and
`/app/tls/metrics_token` do not exist yet: restore does not need them (it ignores a
`metrics_token_file` that is not there; one that exists must still be `0600`/`0400`),
and the `up -d` that follows generates them. If you kept your own copies of the
`secrets/` files, put them back before `up -d`. Restore into the wiped volumes
before the first `up -d`, as above (a stack that has already booted holds a non-empty database and keys,
which restore refuses without `--overwrite-existing --replace-existing-data`).

A restore ends the credentials the archive carried: sessions, personal access tokens,
machine credentials, MFA recovery codes and setup links. After it, log in again
(password and authenticator code), and issue new machine tokens (`keyorix machine token
issue`); a machine token from before the restore is refused with HTTP 401. Pass
`--keep-credentials` to keep them. Details:
[restore-failure-modes.md](operator/restore-failure-modes.md).

Restore refuses a non-empty target by default — the normal flow is restoring
into a fresh database, not overwriting a live one. `--overwrite-existing` lets it
proceed past that check, and on its own it is for re-running an interrupted restore
into an empty database (existing key files, an empty migrated schema). Over a target
that holds data it still refuses (`the restore target database holds data`, nothing
changed; [both refusals](operator/startup-refusals.md#restore-over-a-non-empty-destination)
with their full text); to replace a deployment's data on purpose pass `--overwrite-existing
--replace-existing-data`. Then the existing key files and `keyset.manifest.json` (and, on
SQLite, the database file) are moved aside as `*.pre-restore-<timestamp>`; on
PostgreSQL the target's tables are emptied inside the load transaction and the
archive's rows loaded in their place. **The replaced PostgreSQL rows are not kept
anywhere**: take an `admin backup` of the target first if you may want them back. The
key files and the data are installed together or not at all: a load that fails leaves
the old rows, key files and manifest as they were ("If the restore is interrupted"
below). Builds without #3583 (v0.96.x among them) did neither: they loaded into the
existing tables, failed on the first duplicate key, and had already replaced the key
files (move the newest `dek.key.pre-restore-*` and `kek.salt.pre-restore-*` back to
recover). With such a binary, for example in a rollback, empty the database first and
then restore with `--overwrite-existing`, which the existing key files still need:

```sh
docker compose stop backend
docker compose exec -T postgres psql -U keyorix -d keyorix \
  -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public;'
# the database is an empty schema now; a v0.96.x binary has no --replace-existing-data
docker compose run --rm -v "$PWD/keyorix-backup-YYYY-MM-DD.tar.gz:/tmp/backup.tar.gz:ro" \
  backend ./keyorix-server admin restore --input /tmp/backup.tar.gz --overwrite-existing
docker compose up -d
```

On SQLite, on the same host, restoring an older backup may also need `--allow-rollback`
(see "Version-skipping upgrades" below; the
[refusal](operator/startup-refusals.md#restore-older-than-this-hosts-own-history-rollback-protection)); PostgreSQL has no audit high-water witness, so
into an emptied database it is not asked for. [UPGRADING.md](UPGRADING.md) §7 states
which case applies, including the v0.97.0 binary, which cannot restore in place over a
database a later build has started against;
[operator/upgrade-rollback.md](operator/upgrade-rollback.md) §4B is this procedure as a
verified rollback. A restore you interrupted yourself is the
exception, see "If the restore is interrupted" below.

**Recovery point (RPO).** The recovery point is the backup itself: a restore
brings back exactly what the archive's snapshot held (on PostgreSQL the instant the
`REPEATABLE READ` snapshot was taken, on SQLite the moment the server was stopped),
including the audit chain up to the snapshot, and nothing written afterwards (the
`admin.backup_created` event is recorded in the SOURCE database after the archive is
written, so it is not in the archive; the restore appends its own
`admin.restore_completed` event instead). Your worst-case data
loss is therefore your backup interval plus the time to notice. Keyorix does not
replay a write-ahead log: to shrink the interval below what scheduled `admin backup`
runs give you, add PostgreSQL point-in-time recovery on your own infrastructure
(not provided or verified here; the encryption keys still need the `admin backup`
archive or your own copy). Take a backup after every key rotation. The recovery time
is dominated by `admin restore` (it migrates, loads every table and re-verifies the
audit chain) plus your own provisioning; measure it on your data with the drill below
rather than trusting a number from this page.

**Rehearse it:** `scripts/drills/backup-restore.sh` runs the whole cycle on a
throwaway instance (SQLite or PostgreSQL) and checks that a restore into a fresh
target decrypts every secret, keeps MFA logins, shares and machine tokens working,
verifies the audit chain against an off-host anchor, does not contain what was
written after the backup, and that a tampered archive, a populated target and a
stale backup are all refused. See [operator/drill-backup-restore.md](operator/drill-backup-restore.md).
The `docker compose` commands above are the same operations in containers. On the
e2e VM with the published images, the live backup and its copy-out ran, the DEK
rotation ran, and so did the in-place restore into an emptied database. The
fresh-volume restore after `down -v` was re-run in containers on 2026-12-22 with
images built from `main` (`f29b6c1e0b`), on the bundled PostgreSQL 15 and 16: the commands
above, as written, restored, `verify-audit` reported `VALID`, and MFA login, a secret read
and `keyorix audit verify` all worked afterwards
([pg-pilot-proof.md §6.1a](operations/pg-pilot-proof.md#61a-restore-into-wiped-volumes-re-run-pg-container-drill-3-2026-12-22)).

**Manual `pg_dump`/`psql`** is still a reasonable choice if you already have
a Postgres backup pipeline built around it and don't need the archive's
built-in authentication/audit-verification — it works exactly as before:

```sh
docker compose exec -T postgres pg_dump -U keyorix keyorix | gzip > keyorix-db-$(date +%F).sql.gz
# Encryption keys (the keyorix_keys volume). The example below assumes your
# Compose project is named "keyorix" (true for a plain `git clone .../keyorix`
# checkout run from that directory) -- Compose prefixes every named volume
# with the project name, so the actual volume is <project>_keyorix_keys. If
# your checkout directory has a different name, or you set
# COMPOSE_PROJECT_NAME explicitly, run `docker volume ls | grep keyorix_keys`
# first and substitute the real name below.
docker run --rm -v keyorix_keyorix_keys:/keys -v "$PWD":/backup alpine \
  tar czf /backup/keyorix-keys-$(date +%F).tar.gz -C /keys .
```

To restore a manual dump (into a fresh stack, with the *same* `KEYORIX_MASTER_PASSWORD`):

```sh
docker compose up -d postgres
gunzip -c keyorix-db-YYYY-MM-DD.sql.gz | docker compose exec -T postgres psql -U keyorix keyorix
# Same volume-naming caveat as the backup step above.
docker run --rm -v keyorix_keyorix_keys:/keys -v "$PWD":/backup alpine \
  tar xzf /backup/keyorix-keys-YYYY-MM-DD.tar.gz -C /keys
docker compose up -d
```

After a manual restore, run `docker compose run --rm backend ./keyorix-server admin verify-audit`
(with `backend` stopped) and expect `VALID`.

### Moving from SQLite to Postgres

`admin restore` doesn't care which backend a backup came from, only which one the
*target* config points at. So the move from a Standalone (SQLite) install to a Server
(PostgreSQL) install is `admin backup` on the old instance and `admin restore` into a
config that points at an empty PostgreSQL database: same commands and code path as any
other restore, no separate migration tool (`docs/design-b3-backup-v2.md` §8). It works
for any archive a v2-writing binary produced. An archive from an *older* release that
only wrote the v1 (physical, SQLite-only) format is refused: it carries no signature and
this binary no longer reads it. Restore it with a release that still reads v1 into an
intermediate SQLite database, take a v2 backup of that, and restore *that* into Postgres.

**Verified procedure** (`scripts/migrate/sqlite-to-pg-check.sh`, see
[operator/drill-sqlite-to-postgres.md](operator/drill-sqlite-to-postgres.md), exercises
every step below on a seeded instance):

1. Create an **empty** PostgreSQL database and a role that owns it. Restore creates the
   schema; it refuses a database that already has tables.
2. Stop the SQLite server (`admin backup` refuses beside a live SQLite server).
3. Recommended: export an off-host audit anchor first (`admin audit export-checkpoint`,
   `admin audit export-checkpoint-key`; the server must have run for one checkpoint
   interval). You can then prove after the move that the chain continues from it.
   Export the checkpoint key again after every `rotate-kek`: a key exported before the
   rotation makes `verify-audit` report BROKEN (its reason names the two key versions).
   The same applies on an install with accepted-loss seals (`admin audit accept-loss`).
4. `keyorix-server admin backup --output migrate.tar.gz`. This is the only write the
   procedure makes to the SQLite source: one `admin.backup_created` audit event.
5. On the new host (or the same one): copy `keyorix.yaml`, `certs/` and the secrets
   files, **not** `keys/`; set `storage.type: postgres` and the `database` block
   (host, port, name, user, `ssl_mode`; the password via `KEYORIX_DB_PASSWORD`). Use the
   **same** `KEYORIX_MASTER_PASSWORD`. Keep `storage.encryption.dek_path` and
   `salt_path` exactly as they were. Restore refuses an archive whose key paths
   differ (`restore refuses a mismatched key-file set`), so a binary install's
   archive (`keys/...`) does not restore unchanged into the Compose stack
   (`/app/keys/...`).
6. `keyorix-server admin restore --input migrate.tar.gz`. It installs the key files,
   migrates the empty database, loads every table in one transaction, resynchronises
   the sequences and verifies the audit chain; the last line must read
   `verify-audit on the restored database: VALID`.
7. Optional proof: `admin verify-audit --anchor checkpoint-export.json --checkpoint-key-file checkpoint.key`.
8. Start the server on PostgreSQL.

**What was checked** on a seeded instance (projects, secrets with several versions, a
soft-deleted and a suspended secret, shares, two users with MFA, a group, a machine
identity with a live and a revoked token, a dynamic-secret config, break-glass history,
more than 10,000 audit events after a retention purge): all 78 tables have the same row
counts and checksums on both sides; every secret decrypts with the same keys; password +
TOTP logins, machine tokens (the revoked one stays revoked), shares, suspended and
deleted secrets and the dynamic-secret config's encrypted admin DSN all work on
PostgreSQL; the audit chain verifies and also verifies against the checkpoint exported
from the SQLite instance, so there is **no new genesis**: the restore appends one
`admin.restore_completed` event to the existing chain and nothing else; the signed
retention anchor is byte-identical; the schema epoch matches the binary's.

**Not carried over, by design:** `secret_nodes.cache_epoch` (a trigger-maintained
read-cache stamp; a fresh database starts it at 0), `secret_versions.cache_epoch` (the
same kind of stamp; the DEK-rotation sweep raises it on every version it re-encrypts, so
after `admin encryption rotate` the source holds values above 0 and the restore starts at
0; the ciphertext is carried over unchanged), and the `system_metadata` rows
`schema_epoch`, `schema_min_compatible_epoch` and `role_permissions_generation`, which
the target's own migration writes before the load and the archive must not overwrite.
TOTP anti-replay state *is* carried over: a user who logged in on SQLite is refused the
same code on PostgreSQL within its 30-second step.

**If the restore is interrupted** (`kill -9`, power loss, the database going away): the
row load is one transaction, so the target never holds a partial set of rows, and the key
files are installed only after that transaction commits. A restore killed in between leaves
`.keyorix-restore-journal.json` next to the first key file; the server refuses to start
until `keyorix-server admin restore --recover` finishes the restore (data committed) or
undoes it (not committed) ([start refusal](operator/startup-refusals.md#interrupted-restore--from-code)); if it cannot vouch for a staged key file it refuses and changes
nothing ([recovery refusals](operator/startup-refusals.md#interrupted-restore-recovery-refuses)). Killed before that journal exists, it leaves only `*.restoring-*` files (removed by
the next restore or `--recover`) and, after the migration step, the empty schema, so a plain re-run is
refused: re-run with `--overwrite-existing`, which empties the target's tables inside the
load transaction (that schema holds no data, so `--replace-existing-data` is not needed). What each failure point leaves, and the recovery, are in
[operator/restore-failure-modes.md](operator/restore-failure-modes.md). (Releases up to
v0.96.x installed the key files before the load; see the warning earlier in this section.)

**Rollback.** The SQLite source is not modified by the restore (checked byte for byte,
including after killed restores), so rolling back before you cut over is to keep running
it. After cutover, writes land only in PostgreSQL; there is no reverse sync. To go back
with them, `admin backup` on PostgreSQL and `admin restore` into a SQLite config (the
same commands the other way round; this direction is exercised, at a few hundred thousand
rows, by `scripts/release-qa/scenario_restore_scale.sh`). Keep
the SQLite file and the archive until you have run on PostgreSQL long enough to trust it.

**Audit chain and host time zone.** The check also asserts that the head row of the
audit chain keeps its id and entry hash through the move, and that the first event
written on PostgreSQL (`admin.restore_completed`) carries the migrated head's entry hash
as its `prev_hash`. It runs under a non-UTC host time zone (`TZ=Pacific/Auckland`), and
`server/admin/backup_restore_tz_test.go` covers a zero-`EventTime` audit row 1 across
four host zones (FIX-3088).

**Not verified:** the container variants (Compose, Helm) are pending a run on the e2e VM;
a PostgreSQL target that already holds data (restore refuses it); databases far larger
than the seeded one; any key provider other than the key files
the check uses; and any mixed fleet (several replicas, or a live server during the move:
stop the SQLite server first).

### Version-skipping upgrades

The same property makes skipping releases safe: `admin restore` always
migrates its target to the current schema *before* loading any row, so a
backup taken on an old release restores cleanly on a much newer one in one
step, with no per-version upgrade path to walk through manually. Test it as
a drill before relying on it in production: back up on the old release, spin
up the new release against a fresh database/config, restore, and confirm
`admin verify-audit` reports VALID and a known secret still decrypts to the
expected value.

**Restoring an older backup than this host has already progressed past is
refused by default.** Restoring genuinely can undo history: any revocation
that happened *after* the backup was taken (a suspended account, a deleted
machine credential, a rotated role grant) doesn't exist in that backup's
database, so restoring it silently un-revokes that access. `admin restore`
compares the archive's own certified audit-trail progress against a
host-local witness file (`.audit-highwater-witness`, sibling to the
database, maintained automatically by every server this host runs) *before*
writing anything to disk, and refuses if the archive is behind. This is a
genuine, host-local-only check — it protects against restoring a stale
backup back onto ITS OWN host, but a fresh replacement host (or one whose
data directory, witness file included, was wiped) has nothing to compare
against and cannot be protected by this mechanism alone (see
`docs/design-b3-backup-v2.md` §6.5's stated limitation; a stronger,
externally-anchored check independent of the restoring host's own state is
designed in §6.4 but not yet implemented).

For a genuine disaster-recovery restore of an intentionally older backup that
this refusal stops, pass `--allow-rollback` (SQLite: the witness exists only
there, and advances only when a signed checkpoint is certified; PostgreSQL has none,
[known-limitations.md](operator/known-limitations.md)). This proceeds, but writes an explicit audit event
to the restored database (once its chain is writable again) recording how
far the restore went back (the newest audit event this host knew of and the
archive's own head) — there is no silent, warning-only
path.

## 6. Upgrades

```sh
# docker-compose.yml pins both images to one release tag (release v0.97.0 is
# image :0.97.0: the image tag has no leading "v"). `pull` alone fetches nothing
# new: first edit the `backend` and
# `web` tags to the release you are moving to, then:
docker compose pull          # fetch the published images for those tags
docker compose up -d         # recreate with the new images
```

Only the two `ghcr.io/keyorixhq` images are pinned to an exact release. `postgres:15-alpine`
and `caddy:2-alpine` follow their major version, so `docker compose pull` also fetches the
newest patch release of those; to hold either at an exact version, edit its tag in
`docker-compose.yml` (a PostgreSQL major upgrade is a dump and restore, not a tag change).

Schema migrations run automatically on boot, are additive and are idempotent: they
run again on every start without changing anything.

**Back up first, concretely:**

1. Take the live backup and stream it out (section 5).
2. Copy it off the host and record its `sha256sum`.
3. Make sure the master password is stored off this host too.
4. Run `admin verify-audit` with `backend` stopped
   (`docker compose run --rm --no-deps backend ./keyorix-server admin verify-audit`)
   and check that it says `VALID`.

**Rolling back** depends on the schema floor. Between releases that share it (all of
v0.96.x), setting the pins back and `up -d` is enough, and data written meanwhile is
kept. Across a floor change (v0.96.x → v0.97.0), the old release refuses to start on
the upgraded database, and the only way back is restoring the pre-upgrade backup.

[operator/upgrade-rollback.md](operator/upgrade-rollback.md) is the step-by-step
runbook, verified on v0.96.1 → v0.96.3 with the published images (SQLite and
PostgreSQL). It covers the version/schema matrix, timings and what not to do. v0.96.2
images were never published; go from v0.96.1 to v0.96.3. See
[UPGRADING.md](UPGRADING.md) for what changes on upgrade. In particular, from this
release on, an upgraded deployment whose config never set `security.require_mfa` gets a
grace period before MFA is enforced. It ends at the first administrator MFA enrolment
or 30 days after the first start on the new release, whichever comes first
([details](UPGRADING.md#mfa-after-an-upgrade-the-grace-period-and-its-banner)). An
upgrade within v0.96.x logs no grace line: v0.96.1 → v0.96.3 kept MFA enforced.

### Running more than one replica

Several API replicas behind one load balancer is the ADR-039 topology. This is
what it needs, what the replicas share, and the order to upgrade them in.

**Requirements**

- **PostgreSQL** (SQLite is single-process). Use an HA PostgreSQL you operate (managed,
  Patroni, ...). With a pooler, use `pgbouncer-session` or declare
  `pgbouncer-transaction` (`storage.database.pooler`, docs/postgresql-poolers.md).
- **`storage.encryption.key_dir_lock: database`** on every replica. With the default
  `flock`, every server holds an exclusive flock on its key directory, so a second
  replica on a shared volume refuses to start, or runs unprotected where the
  filesystem does not enforce flock across nodes. Design and key-file inventory:
  [multi-replica-keys.md](multi-replica-keys.md).
- **The same key set on every replica, read-only**: `dek_path`, and `salt_path` or the
  KMS wrapped KEK, with the same master password or KEK source. In Kubernetes this is
  the Helm chart's **Secret mode**, the supported HA mode: `server.keysSecret` names a
  Secret holding `data.key` and `kek.salt`, which you create once with
  `keyorix-server admin encryption key-secret generate` before installing; every
  replica mounts it read-only and none generates keys. The chart refuses
  `server.replicas > 1` without it, and with a ReadWriteMany keys volume. Procedure,
  rotation and crash recovery: [multi-replica-keys.md, "Secret
  mode"](multi-replica-keys.md#secret-mode-helm-serverkeyssecret). A replica that finds
  no DEK while the database already holds secrets refuses to start and does not
  generate a second one.
- **Identical configuration** on every replica, `storage.database.single_writer`
  off, and `security.auth_rate_limit_fallback.replicas` set to the replica count.
  The login, password-reset, SSO-begin and account-lockout limits are counted in
  PostgreSQL, so they hold across replicas ([ADR-040](adr-040-distributed-rate-limiting.md)).
  Only while the database cannot be read or written does a budget fall back to an
  in-memory count in each replica, with the same window and its limit divided by
  the `replicas` setting (see the table below). Left at 1 with N replicas, an
  outage allows up to N times the limit. The fallback is audited
  (`auth.rate_limit_error`), counted (`keyorix_auth_rate_limit_fallback_total`) and
  shown by `/health` (`auth_rate_limit`). The per-principal API limiter and the
  failed-credential budgets (bad API token, bootstrap token, metrics token) are
  always per replica; enforce those at the
  load balancer if you need a cluster-wide figure.

**What is shared, and what is per replica**

| Shared through PostgreSQL | Per replica (in memory) |
|---|---|
| secrets, sessions, tokens, audit chain (one append lock), scheduler leadership (one advisory lock per job), the server-presence lock, the key-initialisation lock, the DEK-rotation redo marker, the schema epoch, the login / password-reset / SSO-begin / account-lockout rate-limit counts | the DEK (loaded at start-up), 30-second token/session caches, the negative-auth cache, the per-principal API rate limiter, the failed-credential budgets, and the in-memory fallback of the shared rate limits (used only while the database fails) |

**Key operations.** A DEK or KEK rotation, `migrate-provider`, and `admin restore`
all need **every replica stopped**. The admin command takes the presence lock
exclusively and is refused while any replica runs. With `key_dir_lock: database`,
`--force` cannot override that. In Secret mode the command runs in a writable
workspace on durable storage (`key-secret unpack` of the current Secret), its result
becomes a **new** key Secret (`key-secret export`), and a `helm upgrade` pointing
`server.keysSecret.name` at it brings the replicas back; a pod that starts with the
old Secret is refused by the DEK epoch. A live `admin backup` (Postgres, no
`--exclusive`) runs next to the replicas.

**Backups: keys apart from data.** Back up the key Secret (the manifest
`key-secret generate`/`export` wrote) **separately** from the database backups: a
different store with different access, and the master password in a third place.
Neither backup opens a secret alone. A database backup needs the key Secret whose
`keyorix.io/dek-fingerprint` annotation equals its `dek.epoch` row, so keep each key
Secret manifest as long as you keep database backups taken under it.

**Upgrade order**

1. Back up (section 5).
2. Roll the replicas to the new image one at a time (RollingUpdate,
   `maxUnavailable: 1`). The first new replica migrates the schema at start-up.
3. While old and new replicas run side by side:
   - Old replicas keep serving. Right after the migration, an old replica can
     answer a few requests with 500 (`cached plan must not change result type`)
     when the new release added columns to a table. Each pooled connection fails
     once per affected query and recovers.
   - When the release raises the schema-epoch floor (this release: 3, see
     [UPGRADING.md §6q](UPGRADING.md)), an old replica that restarts is refused at
     start-up and stays down until replaced by the new image. That is the intended
     state; it does not rejoin.
   - **Exception: the upgrade to schema epoch 15 (audit hash version 3) is not
     rolling.** Stop every old replica before the first epoch-15 replica starts.
     An old replica writes audit rows without `hash_version` after the new
     replica's version 3 rows, and verification reports that as BROKEN, by design
     (ADR-029 amendment "hash version 3";
     [UPGRADING.md §6zzo](UPGRADING.md#6zzo-audit-hash-version-3-schema-epoch-15-old-replicas-fail-closed-during-a-rollout)).
     With the Helm chart and `server.replicas` above 1 (rendered as
     `RollingUpdate`), scale the server Deployment to 0 and wait until no server pod
     is left before `helm upgrade`; the note has the commands. There is no way back
     to v0.97.0 (schema epoch 10) or any release below epoch 15 except restoring a
     backup taken before the upgrade.
   - **Exception: the upgrade to schema epoch 16 (audit segment restart) is not
     rolling either.** Stop every epoch-15 replica before the first epoch-16 server
     or admin command opens the database
     ([UPGRADING.md §6zzp](UPGRADING.md#6zzp-audit-segment-restart-schema-epoch-16-stop-every-older-replica-first)).
   - Do not run audit purges (`POST /api/v1/admin/jobs/purge-audit-logs`), key
     rotations or restores until the rollout has finished. A purge that lands on an
     old replica is refused. After a purge, old replicas report the audit chain
     "broken" until they are replaced.
4. Add new configuration keys (for example `key_dir_lock` when moving from one
   replica to several) only **after** every replica runs a release that knows them,
   in a second rollout. An older binary refuses to start on a config file with a
   key it does not know. In Kubernetes, a pod of the old ReplicaSet that is
   rescheduled mid-rollout reads the new ConfigMap.
5. Rollback across a raised floor is a restore (UPGRADING.md §7), not an image
   downgrade.

Tested natively: a v0.96.1 and a current server against one PostgreSQL database,
with concurrent writes, cross-version reads, a restart of the old one, audit purge
and verification, and a DEK rotation (`scripts/e2e/mixed_version_test.go`).
**Pending live verification:** the same on Kubernetes (two replicas in Secret
mode, kind, with a DEK rotation through a new key Secret),
`scripts/k8s-e2e/multi-replica-secret.sh`, waiting for the e2e VM.

## 7. TLS

**Secure baseline (the default since v0.96.0).** `docker compose up -d` runs the
backend on TLS with a certificate its entrypoint generates on first start (the
`keyorix_tls` volume), has nginx verify it, turns on rate limiting and the
`/metrics` token, and copies the config to a private 0600 file (so the host
file's owner and mode no longer matter, #2922). `admin validate --posture` then
reports no deviations. The former opt-in `docker-compose.secure.yml` and
`keyorix.docker.secure.yaml` were folded into `docker-compose.yml` and
`keyorix.docker.yaml` and removed: drop `-f docker-compose.secure.yml` from any
command or script of yours (see [UPGRADING.md](UPGRADING.md)). For Helm, the
same baseline is `secureBaseline.enabled`, now `true` by default (see
`deploy/helm/keyorix/README.md`).

**ArgoCD / GitOps with Helm.** ArgoCD renders charts with `helm template`, which
cannot look up the cluster, so the baseline's generated certificates and
`/metrics` token would change on every sync. Create the Secret yourself and set
`secureBaseline.existingSecret` (and `auth.existingSecret`); the chart then
generates nothing. Keys and a `kubectl create secret` example:
[`deploy/helm/keyorix/README.md`](../deploy/helm/keyorix/README.md#secure-baseline-with-an-existing-secret-argocd--gitops).

The default stack serves plain HTTP on `8088`. Two ways to get HTTPS:

**Bundled (recommended) — the `tls` profile.** An optional Caddy front-end that
terminates TLS and proxies to the web container:

```sh
# In .env, set KEYORIX_DOMAIN to your real domain (DNS must point here, and
# ports 80 + 443 must be reachable from the internet for the ACME challenge):
#   KEYORIX_DOMAIN=keyorix.example.com
docker compose --profile tls up -d
```

Caddy automatically provisions and renews a publicly-trusted certificate
(Let's Encrypt / ZeroSSL). Issued certs persist on the `caddy_data` volume so
restarts don't re-request them. For a `localhost` value Caddy uses its internal
CA (browsers warn unless you trust Caddy's root). Here Caddy, not the backend,
presents the certificate (the backend's own `tls.cert_file` is not involved), so the
CLI's `ca_file` must name Caddy's root, not a backend certificate (which side verifies
what: [CONFIGURATION.md](CONFIGURATION.md), TLS section). To use the CLI against it,
export that root and point the CLI at it:
`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt`
then `keyorix --ca-file $PWD/caddy-root.crt login --server https://localhost ...`, or
store it once with `keyorix config set ca_file $PWD/caddy-root.crt` (CLI releases
after v0.95.3; with an older CLI, `SSL_CERT_FILE=$PWD/caddy-root.crt` works on Linux
only). When running the `tls` profile,
don't also expose web's `8088` publicly — front everything through Caddy on
80/443.

Caddy runs as uid:gid `65532` (not root), with every capability dropped except
`NET_BIND_SERVICE` and a read-only root filesystem. Earlier releases ran it as
root, so an existing `caddy_data` / `caddy_config` volume is root-owned. **Upgrading
needs no manual step:** the one-shot `caddy-init` service (same profile) chowns
both volumes to `65532:65532` before Caddy starts, and Caddy waits for it to
complete. It is idempotent, so it also runs harmlessly on a fresh or
already-migrated volume; the issued certificates and Caddy's internal CA are
kept. `caddy-init` is the only container in the stack that runs as root, with
only `CHOWN` and `DAC_READ_SEARCH` (read/search, not write: Caddy creates its
storage directories `0700`, so once they belong to `65532` root could not open
them on a second run without it) and no network. It touches only the two Caddy
volumes, changes only entries not already owned by `65532:65532`, and exits.

**Memory limits on scratch space.** Every `tmpfs` in the compose file has an
explicit `size=` (`/tmp` 16-64 MiB, nginx cache 64 MiB, nginx logs 32 MiB, runtime
dirs 1 MiB), and every `emptyDir` in the Helm chart has a `sizeLimit`, so a
runaway writer fills its own capped mount instead of the host's RAM or the node's
ephemeral storage. The backend's `/tmp` (64 MiB) also holds `admin restore`
staging: raise that `size=` if you restore a backup larger than it.

**PostgreSQL user.** The bundled `postgres:15-alpine` runs as uid:gid `70:70` in
both the compose file and the Helm chart (the Debian-based `postgres:*` images use
`999`; if you change the image flavour, change the uid in both places -- the Helm
value is `postgresql.runAsUser`). Compose volumes from earlier releases are already
owned by `70`, so that upgrade needs no `chown`. Helm volumes created by charts
older than this one are owned by `999`: see [UPGRADING.md](UPGRADING.md) §5.

**Your own proxy.** Or terminate TLS at an existing Caddy/Traefik/nginx/LB in
front of the `web` container: point it at `web:80` and forward
`X-Forwarded-Proto: https`.

### Single binary: the generated certificate and the private CA

The compose and Helm paths above do not apply to a plain `keyorix-server` binary. There
`admin init` writes one of two certificates. Checked on a build from `main`
(a1489e221, 2026-12-23), native, SQLite and PostgreSQL.

**Which one `admin init` chooses.** On builds after v0.97.0, with neither `--certificates` nor a
terminal, `admin init` chooses the private CA for `localhost` with the loopback bind and the
root key exported (ADR-126 2.2); on a terminal it asks, and answer 1 is the same choice. The
server then refuses its first start (exit 78) until it has the passphrase and
`server.certificates.private_ca.root_key_export_path`, or `root_key: discard`. The self-signed
certificate is written only with `--certificates self-signed` (or `--tls-dns-name`). v0.97.0 and
earlier write the self-signed certificate by default. An existing `keyorix.yaml` keeps what it
has: a config without a `server.certificates` block stays on its self-signed certificate.

**Self-signed (`--certificates self-signed`: `certs/server.crt`, `certs/server.key`).** Point the CLI at it with
`KEYORIX_CA_FILE=$PWD/certs/server.crt`. It is valid for 396 days (`keyorix doctor`
prints the days left on its `tls` line). When it expires the server still starts and logs
`WARNING: certs/server.crt: TLS certificate expired on <date> ... renew the certificate`,
but the CLI refuses it (`certificate has expired or is not yet valid`) and `keyorix doctor`
fails `reachable` and `tls`. To renew on the same host: stop the server, move
`certs/server.crt` and `certs/server.key` out of the way, run
`keyorix-server admin init --secure-files --config ./keyorix.yaml` (it regenerates only the
files that are missing and keeps `secrets/metrics_token`), start the server, and give every
client that trusts the file the new `certs/server.crt`.

**Private CA (`--certificates private-ca`, the default for a new install).** Clients trust one
CA by its fingerprint, once, and the server certificate is re-issued by that CA at every
start. Without `--name` it serves `localhost` only, on the loopback address.

```bash
# 0600 file holding the passphrase that encrypts the exported CA root key
export KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE=$PWD/secrets/ca_root_passphrase
keyorix-server admin init --certificates private-ca --name keyorix.example.com \
  --root-key-export-path /media/usb/keyorix-ca-root.enc
```

- `--name` is every DNS name or IP address clients type (repeatable).
- `--root-key-export-path` must be an absolute path **outside the install directory**, on
  media you keep offline. `admin init` does not check this ([#5983](https://github.com/keyorixhq/keyorix/issues/5983)):
  a path inside the install directory is accepted, and the first server start then exits 78
  with `...is inside the server's data directory...: the root key must leave this box`.
  Fix `root_key_export_path` in `keyorix.yaml` and start again.
- Export the same `KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE` when you start the server for the
  first time: it writes the encrypted root key then.
- There is no `certs/` directory to back up or restore. The CA lives in the database and is
  covered by `admin backup`; after a restore on an empty host the CA fingerprint was
  unchanged.

At its first start the server prints the CA fingerprint (`SHA256:33:C0:...`) and the
commands to trust it. On each client:

```bash
keyorix-server admin tls status --ca-pem > ca.pem   # on the server host; copy ca.pem to the client
openssl x509 -in ca.pem -noout -fingerprint -sha256 # must equal the fingerprint the server printed
export KEYORIX_CA_FILE=$PWD/ca.pem                  # the CLI (or: keyorix --ca-file ca.pem ...)
```

`keyorix-server admin tls status` prints the same fingerprint and the per-OS command that
adds the CA to the system trust store. **`keyorix-mcp` does not read `KEYORIX_CA_FILE`**
([#5981](https://github.com/keyorixhq/keyorix/issues/5981)): against a private-CA server it
fails with `x509: certificate signed by unknown authority`. Start it with
`SSL_CERT_FILE=$PWD/ca.pem` (verified on macOS; not run on Linux).

### HSTS behind a TLS-terminating load balancer

The `web` nginx itself only speaks plain HTTP, and `Strict-Transport-Security`
over `http://` is wrong, so it sends HSTS **only** when the request came through
a trusted proxy that says `X-Forwarded-Proto: https`. The header is never
trusted from any other client, and never sent for direct HTTP. (The bundled
Caddy profile adds its own HSTS. API responses keep the backend's API CSP and
every other security header exactly as before; only the
`Strict-Transport-Security` decision is made here, and the backend's own HSTS
header is stripped from proxied responses.)

**The backend** (`keyorix-server`, reached directly by your load balancer rather
than through `web`) follows the same rule: it sends HSTS when it serves TLS
itself, or when the TCP peer is in `server.http.trusted_proxies` and says
`X-Forwarded-Proto: https`. The same decision marks the session and CSRF
cookies (and the impersonation stash cookie) `Secure`, so they are no longer sent
without `Secure` behind the load balancer. Set `server.http.trusted_proxies` in
the server config to the load balancer's address as the server sees it; no other
setting is needed. It is an HTTP-only key: under `server.grpc` it does nothing and
logs a warning at start. Value and options:
[CONFIGURATION.md](CONFIGURATION.md#server) ("Strict-Transport-Security" and
"Secure cookies").

To check it, request the server port with the forwarded header. The server
trusts that header only from an address in `trusted_proxies`, so the response
shows HSTS and `Secure` cookies only when you run `curl` from such an address (or
through the load balancer itself); from any other address the same command shows
neither, which is correct:

```sh
curl -sI -H 'X-Forwarded-Proto: https' http://server-host:8080/health | grep -i strict
```

To see the cookie flag, log in the same way and look at `Set-Cookie`
(`kx_session` and `csrf_token` end in `; Secure` when the request is trusted):

```sh
curl -si -H 'X-Forwarded-Proto: https' -H 'Content-Type: application/json' \
  -d '{"username":"USER","password":"PASSWORD"}' http://server-host:8080/auth/login | grep -i set-cookie
```

| Setting (`.env`, passed to `web`) | Default | Meaning |
|---|---|---|
| `KEYORIX_WEB_TRUSTED_PROXIES` | empty | Comma-separated IPs/CIDRs of the load balancer(s), **as `web` sees them** (the TCP peer address). Keep it equal to the backend's `server.http.trusted_proxies`. Empty = nothing trusted = no HSTS. |
| `KEYORIX_WEB_HSTS` | `auto` | `auto`: on when trusted proxies are set; `on`: same; `off`: never send HSTS from `web`. |
| `KEYORIX_WEB_HSTS_MAX_AGE` | `31536000` | `max-age` in seconds. |
| `KEYORIX_WEB_HSTS_INCLUDE_SUBDOMAINS` | `true` | Adds `includeSubDomains`; `false` drops it. |

Invalid values (anything that is not an IP/CIDR, a bad mode, a non-numeric
`max-age`) stop the container at start rather than trusting more than intended.
These variables need a `web` image that contains this feature (releases after
v0.95.3); older images ignore them and send no HSTS.

Helm: the chart's Ingress routes every path to `web`, so browsers only ever see
the web nginx's HSTS decision (the backend's header is stripped from proxied API
responses). The server's own `trusted_proxies` is `server.trustedProxies`
(default empty, validated as IPs/CIDRs). It is needed only if something other
than the web pod reaches the server through a TLS-terminating load balancer, and
then it also makes the session and CSRF cookies `Secure` for that traffic. For the
web tier: `web.trustedProxies` (list of CIDRs; the address the web pod sees, i.e.
the ingress-controller pods for an in-cluster ingress, not the cloud LB's public
address), `web.hsts.mode` (`auto`|`on`|`off`; `on` without `web.trustedProxies`
fails the render), `web.hsts.maxAge`, `web.hsts.includeSubDomains`. All default to
"no HSTS from this layer". Example:

```yaml
web:
  trustedProxies: ["10.42.0.0/16"]   # ingress-nginx pod CIDR
```

Check it with the proxy's address and header (a request from an untrusted
address must show no `Strict-Transport-Security` even with the header forged):

```sh
curl -sI -H 'X-Forwarded-Proto: https' http://web-host/health | grep -i strict
```

The single-binary `keyorix-server` also supports TLS directly
(`server.http.tls` in the config) for non-Docker deployments. A config written by
`keyorix-server admin init` already has it on, with `security.require_transport_tls: true`
and, on builds after v0.97.0, a private CA for `localhost` by default (a self-signed
`certs/server.crt` with `--certificates self-signed`, and on v0.97.0 and earlier); see
"Single binary: the generated certificate and the private CA" above, or see
[CONFIGURATION.md](CONFIGURATION.md#the-generated-config-is-the-secure-baseline)
for the proxy-terminated variant.

## 8. Metrics (Prometheus)

The backend exposes Prometheus metrics at **`GET /metrics`**. With
`server.http.metrics_token` or `metrics_token_file` set it requires
`Authorization: Bearer <token>`; a config written by `admin init` points
`metrics_token_file` at a generated `secrets/metrics_token` (0600), so give
Prometheus that token (`authorization: { credentials_file: ... }` in its scrape
config). Without a token it is unauthenticated: keep it inside your perimeter,
don't expose it publicly. It includes Go
runtime + process collectors and per-route HTTP metrics
(`keyorix_http_requests_total`, `keyorix_http_request_duration_seconds`). Point
your own Prometheus at `backend:8080/metrics`.

### Background scheduler health

The periodic jobs (anomaly detection, retention purge, auto-rotation,
certificate-expiry scan, audit checkpoints, …) each export their own health, labelled
by `scheduler`:

| Metric | Type | Meaning |
|--------|------|---------|
| `keyorix_scheduler_runs_total{scheduler,outcome}` | counter | Ticks by outcome: `success`, `failure`, or `skipped`. |
| `keyorix_scheduler_run_duration_seconds{scheduler}` | histogram | Duration of ticks that actually ran (success or failure). |
| `keyorix_scheduler_last_run_timestamp_seconds{scheduler}` | gauge | Unix time of the last tick that ran. |
| `keyorix_scheduler_last_success_timestamp_seconds{scheduler}` | gauge | Unix time of the last **successful** tick. |

`skipped` is normal, not an error: in an HA deployment only one replica holds the
single-writer advisory lock (ADR-039) per tick, so the others skip — and a job can
also stand itself down (e.g. an active legal hold pauses a purge). Alert on a job that
has stopped *succeeding*, e.g.:

```
time() - keyorix_scheduler_last_success_timestamp_seconds{scheduler="auto_rotation"} > 3600
```

or, for a job that has never once succeeded since boot,
`absent(keyorix_scheduler_last_success_timestamp_seconds{scheduler="auto_rotation"})`.
Only enabled schedulers appear; the gauges are absent until a job first runs.

### Notification delivery

Every notification channel (webhook, Slack, Teams, email) exports its delivery health
under a shared `channel` label, so a wedged or failing destination is visible rather
than buried in logs:

| Metric | Type | Meaning |
|--------|------|---------|
| `keyorix_notify_deliveries_total{channel,outcome}` | counter | Deliveries by channel (`webhook`/`slack`/`teams`/`email`) and terminal outcome: `delivered`, `failed` (a permanent error or retries exhausted), or `dropped` (the bounded queue was full). |
| `keyorix_notify_delivery_retries_total{channel}` | counter | Retries made after a transient failure (a 5xx / 429 for HTTP channels, an SMTP/transport error for email). |

Transient failures are retried with exponential backoff; permanent ones (a `4xx`, a bad
address) are not retried. A rising `failed`/`dropped` rate means a destination is
unhealthy or too slow — alert on
`rate(keyorix_notify_deliveries_total{outcome=~"failed|dropped"}[5m]) > 0`.

### SIEM audit forwarding

When SIEM forwarding is enabled, the audit-event forwarder (Splunk HEC / Datadog /
webhook) exports the same delivery health — losing audit events silently is a SOC 2 /
ISO 27001 finding, so a wedged or failing SIEM should page:

| Metric | Type | Meaning |
|--------|------|---------|
| `keyorix_siem_forwards_total{outcome}` | counter | Forwards by terminal outcome: `delivered`, `failed` (a 4xx or retries exhausted), or `dropped` (the bounded queue was full). |
| `keyorix_siem_forward_retries_total` | counter | Forwards retried after a transient (5xx / 429 / transport) failure. |

Transient failures retry with exponential backoff; `4xx` is permanent. Alert on
`rate(keyorix_siem_forwards_total{outcome=~"failed|dropped"}[5m]) > 0` — a SIEM that is
dropping or failing audit events is a compliance gap.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `KEYORIX_SECRETS_GID is required` on `up` | `./scripts/selfhost/init-secrets.sh` has not been run (it creates `./secrets/*` and writes the gid to `.env`). |
| `bind source path does not exist: .../secrets/...` on `up` | Same: run `./scripts/selfhost/init-secrets.sh`, or point `KEYORIX_SECRETS_DIR` at your secrets directory. |
| Backend exits with `tls error: server refused TLS connection` (or an `x509:` error) at start-up | The server connects to the bundled Postgres with `ssl_mode: verify-full` and never falls back to plaintext. Postgres is not serving TLS (the `postgres` service was changed, or started from an older `docker-compose.yml`), or presents a certificate other than `secrets/postgres_tls.crt`. Re-run `./scripts/selfhost/init-secrets.sh`, then `docker compose up -d --force-recreate postgres backend`. |
| Backend exits with `KEYORIX_MASTER_PASSWORD_FILE ... permission denied` | `KEYORIX_SECRETS_GID` in `.env` is not the group of the files in `./secrets`. Re-run `init-secrets.sh` (it fixes the gid in `.env` and keeps your files). |
| Backend logs `password authentication failed` | The `postgres_data` volume was initialised with a different password. For a *new* install, `docker compose down -v` and start fresh (this wipes data — only for a clean install). |
| Backend can't decrypt secrets after a change | `KEYORIX_MASTER_PASSWORD` changed or the `keyorix_keys` volume was lost. Restore both from backup (section 5). |
| Login returns 404 | Reverse proxy not forwarding `/auth/` — Keyorix serves login at the root path, not under `/api/`. The bundled `web` image already handles this. |
| Server refuses to start: `database schema epoch N is newer than this binary's schema epoch M` (multi-replica deployments only — see [ADR-039](adr-039-ha-deployment.md); the bundled Helm chart runs 1 replica by default and cannot hit this until the chart's replica count is raised with `--set server.replicas=2` or more) | Two possible causes, and the message can't tell them apart on its own — check the "recorded at ... ago" timestamp in the log line against your own rollout: **(a) rolling upgrade in progress** — a sibling replica already migrated to the new schema epoch, and this pod is still running the old binary. Expected and self-resolving: this pod will be replaced by the new image (or crash-loop briefly) until the rollout completes, then it stops recurring. This repo does not orchestrate that rollout for you (see ADR-039). **(b) genuine downgrade** — this binary was rolled back against a schema a newer version already migrated. Upgrade this binary to match, or restore a backup taken before the newer version ran. The server deliberately refuses to start rather than guess which case applies — see [ADR-097](adr-097-schema-epoch-downgrade-guard.md) and [ADR-101](adr-101-schema-epoch-compatibility-floor.md). |

### SQLite write contention (`503` + `Retry-After`)

SQLite allows one writer at a time, so a single Keyorix process queues its write
transactions behind an in-process gate (first come, first served). A write waits
up to **10 seconds** for its turn. If it does not get one, the request fails fast
with **`503 Service Unavailable`** and a `Retry-After: 5` header (gRPC:
`UNAVAILABLE` with a `retry-after` trailer) instead of stalling or returning a
generic `500`. The response body is fixed and carries no storage detail; the
server logs one `write gate contention: <method> <path> answered 503` line per
affected request.

What to do when you see it:

- **Occasional, during a burst** (bulk import, a rotation job, a CI fleet
  starting at once): expected back-pressure. Clients should honour `Retry-After`
  and retry; idempotent requests can be retried blindly, others should check
  state first, because a request that runs several write transactions may have
  committed an earlier one.
- **Sustained** (a steady stream of `write gate contention` lines): the instance
  is write-saturated. Reduce concurrent writers (stagger jobs, lower client
  parallelism), make sure the database file is on local SSD rather than network
  storage, and check that nothing else holds the file open for writing (a backup
  or admin CLI command running beside the server holds the lock too). If the
  workload is genuinely write-heavy or multi-replica, move to Postgres (see
  "Moving from SQLite to Postgres" in section 5): the gate exists only for SQLite.
- Raising `storage.database.max_open_conns` does **not** help: writes are
  serialized regardless of pool size, and a bigger pool only adds readers.

The login and MFA endpoints (`/auth/...`) are deliberately exempt from the
`503`: a storage failure there after a credential matched is reported exactly as a
wrong credential, so the response cannot be used to confirm a guess.

## 10. Single-binary / air-gapped deployment

For environments where Docker isn't available, `keyorix-server` is a single Go
binary that runs against SQLite or PostgreSQL (a config with `storage.type: postgres`
and a `dsn`: `admin init --storage-type postgres` writes the config with `storage.type: postgres`
on a build that has that flag (v0.96.3 and older do not: edit the config `admin init` generates);
add the `dsn`, then run `admin init` again to finish. Init creates no SQLite file for it and
leaves the database alone: `admin migrate` creates the schema), and
`KEYORIX_MASTER_PASSWORD` + `KEYORIX_DB_PASSWORD` set, or their `_FILE` forms; the
steps are in [operations/postgres-single-binary.md](operations/postgres-single-binary.md))
— and it can serve the **web dashboard from the binary
itself**, so the whole product is one file plus a database. No web container, no
nginx.

```sh
make build-ui      # builds web/ (the dashboard, ADR-070) and embeds it into
                   # bin/keyorix-server
KEYORIX_CONFIG_PATH=./keyorix.yaml KEYORIX_MASTER_PASSWORD=… KEYORIX_DB_PASSWORD=… ./bin/keyorix-server
```

(Write the config and keys first with `admin init`, `admin encryption init` and
`admin migrate`, as in [QUICK_START.md](../QUICK_START.md); prefer the
`KEYORIX_*_FILE` forms over putting secrets in the environment.)

Copy `keyorix-server` to the target host, point it at PostgreSQL, and the API +
UI are served on one port (default 8080). A config from `admin init` serves HTTPS
there: by default, on builds after v0.97.0, from a private CA for `localhost` on the loopback
address (add `--name <dns-or-ip>` to `admin init` for the names clients type, see
"Single binary: the generated certificate and the private CA" above); with
`--certificates self-signed`, and on v0.97.0 and earlier, from a generated self-signed certificate.

`make build` (without the UI) produces an API-only binary that serves a small
placeholder page in place of the dashboard — use `make build-ui` for the full
single-file deployment.
