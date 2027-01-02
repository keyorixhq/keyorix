# Pilot install: single node, PostgreSQL, TLS, backups, monitoring

Just trying Keyorix on one machine? [../getting-started.md](../getting-started.md) is the
shorter first run (one binary, SQLite). Coming from Vault? Start at
[../migrate-from-vault.md](../migrate-from-vault.md).

This is the one install path supported for a first pilot. It is deliberately narrow so
that everything on it is documented, tested and recoverable:

- **One host**, Docker Compose, the published images of one release tag.
- **PostgreSQL** (the bundled container, over TLS) as the data store.
- **TLS** terminated by the bundled Caddy front-end (or your own proxy).
- **Audit durability** chosen on purpose: `strict` or `standard`.
- **Off-host backups** and a restore you have rehearsed.
- **Monitoring** of health, metrics and the audit chain.

Not on this path: high availability or several replicas, SQLite, a managed database,
Kubernetes (the install journeys J1 to J6 run nightly and two replicas were run on a kind
cluster, see [pg-pilot-proof.md](pg-pilot-proof.md) 6.5; see also the [Helm chart](../../deploy/helm/keyorix/README.md) and
[operator/j8-kubernetes.md](../operator/j8-kubernetes.md)), edge devices
([edge-deployment.md](../edge-deployment.md)) and air-gapped hosts
([AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md)).

Each step names the document that has the detail. This page was written from the code
and the Compose files. The Compose procedure was run end to end on a test host, including a restore
into wiped volumes ([pg-pilot-proof.md](pg-pilot-proof.md) section 6 and 6.1a); run it once on your
own staging host before the pilot.

> **Check the release first.** This page lives on `main` and describes `main`. The tag
> v0.97.0 (2026-11-25) has `docs/operations/`, `scripts/drills/`, a `docker-compose.yml`
> pinned to the 0.97.0 images, `admin init --storage-type` and the two settings this page
> uses (`storage.database.audit_durability` in step 3 and `storage.database.ssl_root_cert`
> in [SELF_HOSTING.md §3](../SELF_HOSTING.md#3-configuration-env-and-secrets)). It does not
> have every drill script of `main` (`recover-admin.sh`, `break-glass.sh` and `kek-archive.sh`
> were added after v0.97.0), so read the runbooks from the repository, not from your clone. Before you
> start, confirm that the tag you chose has published images
> (`docker manifest inspect ghcr.io/keyorixhq/keyorix-server:<tag without v>`); if it has
> none, use the [binary-only variant](#binary-only-variant-no-published-images) below.
> v0.96.2 and older have none of the above: `git clone --branch v0.96.2` has no
> `docs/operations/`, no `scripts/drills/` and no `docs/operator/drill-*.md`, and the server
> rejects both settings and stops with `field ... not found in type config.DatabaseConfig`.
> On v0.96.2, give the server a PostgreSQL `dsn` with `sslrootcert=` instead of `ssl_root_cert`.

## 0. Before you start

- A Linux host with Docker Engine 24+ and the Compose plugin (`docker compose version`),
  and a reliable clock (NTP): the audit trail and checkpoints use the host clock.
- A DNS name pointing at the host, with ports 80 and 443 reachable from the internet
  for the automatic certificate. On a closed network use your own proxy instead
  ([SELF_HOSTING.md §7](../SELF_HOSTING.md#7-tls), "Your own proxy").
- A place **off this host** for backups, and a password manager (or sealed envelope) for
  the master passphrase and the admin recovery key.
- The release tag you will run. Use the newest tag from the
  [releases page](https://github.com/keyorixhq/keyorix/releases); examples below use
  `v0.97.0`.
- Read the [known limitations](../operator/known-limitations.md) (what you can meet during
  the pilot, with the workaround for each) and [SIZING.md](../SIZING.md) (what decides the
  size of the host, and which figures are measured or not measured yet).

## 1. Get the release

```bash
git clone --branch v0.97.0 --depth 1 https://github.com/keyorixhq/keyorix.git
cd keyorix
```

At a release tag `docker-compose.yml` pins the server and web images to that same release
(a test keeps them in step). Do not run `main` for a pilot, and never `latest`.
Verifying the release artifacts (checksums, signature, SBOMs, provenance, images): run
`scripts/release/verify-release.sh v0.97.0` from this clone and read
[operator/verifying-releases.md](../operator/verifying-releases.md). The
[hardening guide §10](../security/hardening-guide.md#10-supply-chain-and-updates) is the
policy (pin a tag, check digests), not the procedure.

## 2. Generate the secrets

```bash
cp .env.example .env
./scripts/selfhost/init-secrets.sh
```

Edit `.env`: set `KEYORIX_ADMIN_EMAIL` to the admin's real address (a dot in the domain)
and `KEYORIX_DOMAIN` to your DNS name. `init-secrets.sh` writes the database password,
the **master passphrase**, the first-admin password, a bootstrap token and the
PostgreSQL TLS certificate into `./secrets` (never printing a value), and records
`KEYORIX_SECRETS_GID` in `.env`. Run it as your own user, not root.

Then hand the files to root, keeping your group, with the command the script prints:
`sudo chown root:<your gid> secrets/*`. Without it the backend refuses to start
([the refusal](../operator/startup-refusals.md#key-files-readable-by-others-or-owned-by-another-account--from-code); the
server does not trust a secret file its own uid could rewrite,
[SELF_HOSTING.md §3](../SELF_HOSTING.md#3-configuration-env-and-secrets)). If your uid is
`1001` (the second user on many Linux installs, and the uid the server container runs
as) the script exits 1 before writing anything ("Nothing was written") because every file
it would create would be owned by the server's uid, which the server refuses: run it as a
different regular user. Running `sudo chown root:<your gid> secrets/*` and then the
script again only helps when those files already exist (a re-run after the `chown`).

**Copy `secrets/master_password` into your password manager now.** It derives the key that
encrypts every secret: changing it after first boot, or losing it together with the
`keyorix_keys` volume, makes every stored secret unrecoverable. Details:
[SELF_HOSTING.md §3 and §4](../SELF_HOSTING.md#3-configuration-env-and-secrets).

## 3. Choose the audit durability

Both levels commit the audit row before a secret is returned. The difference is a crash:

| | `strict` | `standard` (PostgreSQL default) |
|---|---|---|
| OS crash or power loss | loses nothing | can lose the last few hundred milliseconds of audit entries (a tail, never a gap) |
| Server process crash | loses nothing | loses nothing |

Pick `strict` if your compliance position is "every disclosed secret has an audit record
that survives power loss", or if you do not control the host's power and disk cache.
`standard` is reasonable on a UPS-backed host or replicated block storage. To pick
`strict`, add one line under `storage.database` in `keyorix.docker.yaml` **before the
first start** (needs v0.97.0 or newer; v0.96.2 and older refuse the key, see the
note at the top and [the refusal](../operator/startup-refusals.md#unknown-or-misplaced-key)):

```yaml
storage:
  database:
    audit_durability: strict
```

Write down which you chose. Background and the full comparison:
[hardening guide §5a](../security/hardening-guide.md#5a-audit-durability-levels),
[PERFORMANCE.md](../PERFORMANCE.md#audit-durability).

## 4. Start the stack with TLS

```bash
docker compose --profile tls up -d
docker compose --profile tls ps
docker compose logs backend
```

`caddy` and `caddy-init` sit in the `tls` profile (`docker-compose.yml`), so every
Compose command that acts on the whole stack (`up`, `ps`, `pull`) needs `--profile tls`, as
here and in step 10; without it `ps` does not list Caddy and `pull && up -d` skips it. To
type it once, run `export COMPOSE_PROFILES=tls` in the shell (or put `COMPOSE_PROFILES=tls`
in `.env`). Commands that name one service (`stop backend`, `run --rm backend ...`) do not
need it.

The bundled PostgreSQL is `postgres:15-alpine`. To pilot on 16, put this in
`docker-compose.override.yml` before the first `up` (the TLS command and the uid 70 data
directory are the same; walked end to end in
[pg-pilot-proof.md §6](pg-pilot-proof.md#6-container-install-on-the-e2e-vm)):

```yaml
services:
  postgres:
    image: postgres:16-alpine
```

First boot takes a while (migrations and key derivation). The backend log ends with
`Admin bootstrap complete.`; if it shows `ERROR:` lines instead, see
[SELF_HOSTING.md §2](../SELF_HOSTING.md#2-quick-start) ("First boot check"). Caddy
obtains and renews the certificate. Open `https://<your domain>/`.

The `web` container also publishes plain HTTP on port 8088. **Block 8088 at the host
firewall** so the only way in is Caddy on 443 ([SELF_HOSTING.md §7](../SELF_HOSTING.md#7-tls)).
The bundled PostgreSQL and the backend's port 8080 are not published.

## 5. First login: enrol MFA, set your own password

Log in as `admin` with the password in `./secrets/admin_password` (`security.require_mfa`
is on, so this first session can only enrol a second factor). In the web UI that is
Profile → Security; with the CLI (`change-password` is optional but sensible, since the
generated password sits in a file on the host):

```bash
keyorix login --server https://<your domain> --username admin
keyorix mfa enroll
keyorix mfa activate
keyorix change-password
```

What the terminal asks, in order (each prompt appeared before the command waited, in a
real terminal on the e2e VM):

- `keyorix login`: `Password:`, then after MFA is on `Authenticator code (or an unused recovery code):`.
- `keyorix mfa activate`: `Enter TOTP code from your authenticator app:` **and then a second
  prompt, `Account password:`**. A script that answers only the first one hangs.
- `keyorix change-password`: `Current password:`, `New password:`, `Confirm new password:`.

Passwords and codes are not echoed, except on v0.97.0's CLI, which **echoes the typed code (TOTP or recovery code)**
at `mfa activate` and `mfa stepup` (hidden on `main`, CLI-PROMPT-ECHO-1). A TOTP code is
single-use, so that is a screen-sharing and scrollback concern, not a stored credential.

With the bundled Caddy and a name that is not public (`localhost`, a lab host), the CLI
does not trust Caddy's internal CA. Copy the root out
(`docker compose --profile tls exec -T caddy cat /data/caddy/pki/authorities/local/root.crt`)
into a file and point the CLI at it with `keyorix config set ca_file <path>`; the CLI
refuses a CA file that other users can write, so `chmod 600` it first. `down -v` creates a
new CA, so fetch it again after one.

Save the recovery codes `mfa activate` prints, offline. The code you activated with is
single-use: the next `keyorix login` needs the authenticator app's next code. Keep the `admin_password` file:
Compose needs it to exist at every `up`, and it is only read at first boot.
[QUICK_START.md](../../QUICK_START.md#enrol-mfa-required-on-first-login),
[SELF_HOSTING.md §2](../SELF_HOSTING.md#2-quick-start).

## 6. Generate the admin recovery key

If every admin is ever locked out, `keyorix-server admin recover-admin` on the host needs a
recovery key, and none exists until you create one. Admin commands need the database to
themselves, so stop the backend first:

```bash
docker compose stop backend
docker compose run --rm backend ./keyorix-server admin recovery-key rotate
docker compose start backend
```

On a terminal outside a container the key is printed once; in a container it is never printed
and is saved to a recovery sheet instead (next paragraph). Store it offline, away from this
host. It does not stay behind in
Docker: with the default `json-file` log driver the key was in no container log and no
file under `/var/lib/docker/containers`, and `run --rm` leaves no container
([pg-pilot-proof.md §6.4](pg-pilot-proof.md#64-the-recovery-key-and-docker-logs)).
A `run` container that is killed mid-command (a closed terminal) is not removed by `--rm`
and keeps the database lock: `docker ps -a`, then `docker rm -f` it, before the backend
will start.
[SELF_HOSTING.md §2](../SELF_HOSTING.md#2-quick-start),
[operator/j5-lost-admin.md](../operator/j5-lost-admin.md).

**Where the sheet goes in a container.** The recovery sheet is the only copy of the key, so
it must be written to storage that outlives the container: in Compose, a directory mounted
from the host (`docker compose run --rm -v /media/usb/keyorix:/recovery backend ...`, then
save to `/recovery/<file name>`); in Kubernetes, a path on a mounted volume or PVC, in a
directory of its own, not the data PVC's keys directory. Never `/tmp` (a tmpfs in the shipped
`docker-compose.yml`) or a relative path. The same rule holds without a terminal: with
`--recovery-key-file <path>`, or `--output <path>` with `--recipient`, the command now
refuses a container-local path (`Not saved: ... is on the container's own filesystem` or
`... is in memory (tmpfs)`, followed by the mount hint), before it generates a key, so the
previous key stays valid. Run in a container that Keyorix does not recognise as one, the check
is not applied: mount the sheet directory anyway.

## 7. Prove the posture

```bash
docker compose stop backend
docker compose run --rm backend ./keyorix-server admin validate --posture
docker compose start backend
```

Expected: `No deviations found.` Anything listed is a deviation from the secure baseline;
fix it before real secrets go in ([CONFIGURATION.md](../CONFIGURATION.md#security),
[hardening guide](../security/hardening-guide.md)). Then store a first secret and read it
back ([QUICK_START.md](../../QUICK_START.md#use-it)).

To check the connection from your workstation at any time, run `keyorix status` (server,
logged in, health, version compatibility) or `keyorix doctor` (v0.97.0 and newer: reachability,
TLS, version, clock, login and the audit chain in one run, exit 1 if a check fails). The
host-side checks are `keyorix-server admin diagnose` (stop the backend first, like every
`admin` command) and the posture check above. The `keyorix` CLI also runs on a Mac: the release has
`keyorix_darwin_arm64` and `keyorix_darwin_amd64` ([QUICK_START.md](../../QUICK_START.md#get-the-binaries)).

## 8. Backups

A complete backup is the database **and** the encryption keys in one archive. On
PostgreSQL it runs beside the live backend:

```bash
docker compose exec -T backend ./keyorix-server admin backup --output /tmp/backup.tar.gz
(umask 077 && docker compose exec -T backend cat /tmp/backup.tar.gz > ./keyorix-backup-$(date +%F).tar.gz)
docker compose exec -T backend rm /tmp/backup.tar.gz
```

Do not copy the archive out with `docker compose cp`: the backend's `/tmp` is a tmpfs, which
`docker cp` cannot read (`Could not find the file ... in container`), so the archive is
streamed out with `exec -T ... cat` as above (same form as
[SELF_HOSTING.md §5](../SELF_HOSTING.md#5-backup-and-restore)). That `/tmp` is capped at
64 MiB: raise `size=` in `docker-compose.yml` if your archive is larger.

Schedule it (cron or a systemd timer), copy the archive **off the host** each time, and
remove the copy in the container's `/tmp` (the last line above). Use `exec -T` in the
scheduled job: cron and systemd have no terminal, and `exec` allocates one unless you pass `-T`. Also:

- Keep `master_password` backed up separately from the archives; an archive without it
  cannot be restored.
- Take an audit anchor and keep it on media you do not keep with the backups.
  `export-checkpoint` only exports the latest checkpoint the scheduler wrote (every 24 hours
  by default); it does not write a new one, so an anchor taken without a fresh checkpoint can
  stop far behind the chain (a walk showed a head 100 events behind). First write one
  with the backend still running: `keyorix audit checkpoint`. The export needs the database
  to itself, so schedule it in a maintenance window:
  `docker compose stop backend`, then
  `docker compose run --rm -v "$PWD/anchors:/out" backend ./keyorix-server admin audit export-checkpoint --output /out/checkpoint-DATE.json`,
  then `docker compose start backend` (create `anchors/` first, writable by uid 1001).
  [AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md).
- **Restoring into wiped volumes (`down -v`, a new host)** works straight from the empty
  install. The archive must be owned by uid 1001 with mode 0600 to be read in the container
  (`sudo chown 1001 archive; chmod 600 archive`). Run
  `docker compose run --rm -v "$PWD/archive.tar.gz:/tmp/backup.tar.gz:ro" backend ./keyorix-server admin restore --input /tmp/backup.tar.gz`
  and then `docker compose --profile tls up -d`. The one-off run skips the entrypoint's first-boot file
  generation, so `/app/tls/metrics_token` does not exist yet; restore ignores a
  `metrics_token_file` that is absent (one that exists must still be `0600`/`0400`) and the
  `up -d` generates it (issue #5356; the earlier workaround of `up -d` first and
  `--overwrite-existing --replace-existing-data` is no longer needed). The restore prints
  `verify-audit on the restored database: VALID`; log in with the password and the MFA
  device the archive holds (the ones from the backup, not the ones in `secrets/`). The
  restore ends every session, personal access token, machine credential and unused MFA
  recovery code the archive carried, so everyone signs in again and tokens are reissued
  (`--keep-credentials` keeps them valid, recorded in the audit trail). This
  restore into wiped volumes passed on PostgreSQL 15 and 16 (PG-CONTAINER-DRILL-3, section 6.1a of
  [pg-pilot-proof.md](pg-pilot-proof.md#61a-restore-into-wiped-volumes-re-run-pg-container-drill-3-2026-12-22));
  the config-loading part is also covered by
  `TestLoadConfigForRestore_ShippedComposeConfigOnWipedVolumes`.
- **Rehearse a restore** on a spare host before the pilot starts and after any upgrade
  (`admin restore` runs `verify-audit` and fails if the chain is broken).
  `scripts/drills/backup-restore.sh` runs the whole cycle on a throwaway instance; it
  needs a checkout of `main`, a Go toolchain and the current CLI, not the release binaries
  ([operator/drill-backup-restore.md](../operator/drill-backup-restore.md)). Your recovery
  point is your backup interval, so choose it with that in mind
  ([SELF_HOSTING.md §5](../SELF_HOSTING.md#5-backup-and-restore), "Recovery point"). A restore into a
  host that has already progressed past the backup is refused unless you pass
  `--allow-rollback` ([the refusal](../operator/startup-refusals.md#restore-older-than-this-hosts-own-history-rollback-protection)).
  A restore into a database that holds data is refused too
  ([both messages](../operator/startup-refusals.md#restore-over-a-non-empty-destination)). Procedure and caveats:
  [SELF_HOSTING.md §5](../SELF_HOSTING.md#5-backup-and-restore).

## 9. Monitoring

- **Liveness:** `GET /health` through Caddy (`https://<your domain>/health`); `docker compose
  --profile tls ps` shows health for each service.
- **Metrics:** the backend serves Prometheus metrics at `GET /metrics` and requires the
  token the entrypoint generated (`/app/tls/metrics_token` in the `keyorix_tls` volume).
  The backend's port is not published, so the scraper has to run on the Compose network
  and be given that token; do not expose `/metrics` publicly. Metric names and ready-made
  alert expressions (scheduler health, notification delivery, SIEM forwarding):
  [SELF_HOSTING.md §8](../SELF_HOSTING.md#8-metrics-prometheus).
- **Audit chain:** a restore drill (step 8) runs `admin verify-audit` for you. On the live
  stack, `keyorix audit verify` (add `--full` to re-walk every row) checks the chain over the
  API without stopping the backend. It exits 0 only for `VALID`: 1 for `BROKEN` or
  `NOT PROVEN` (no recent full verification covers the older rows yet), 4 for `SEALED`
  (an accepted audit loss). **Monitor `audit verify`, not `keyorix doctor`, for the chain
  state.** `doctor` reports `NOT PROVEN` as a warning and still exits 0, and shows
  the audit check as `SKIP` (also exit 0) when the account lacks `audit.read` (HTTP 403), so a
  green `doctor` does not prove the chain (its audit check fails only on a broken chain). The offline check is stronger, because it can use the checkpoint key and an anchor
  you hold, but it needs the maintenance window of step 8: stop the backend, run
  `docker compose run --rm backend ./keyorix-server admin verify-audit`, start the backend.
  Its exit codes (from `admin verify-audit --help`): 0 `VALID`; 1 `BROKEN` (tamper
  detected); 2 `INDETERMINATE` (could not fully verify, for example an unauthenticated
  retention gap or no key to check a truncation); 3 usage or input error (bad DSN,
  unreadable file, malformed key or anchor, or an unloadable config file); 4 `SEALED` (the
  rows that remain verify, but an audit loss was accepted with `admin audit accept-loss`, so
  the chain is never `VALID` again); 5 `REPAIRED` (every row verifies, but modified rows were
  restored to their certified originals, so the chain is never `VALID` again). Anything but 0 needs investigating
  ([AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md)).
- **SIEM:** for a regulated pilot, forward audit events (`audit.siem`) and alert on
  `rate(keyorix_siem_forwards_total{outcome=~"failed|dropped|spool_corrupt"}[5m]) > 0`
  (`spool_corrupt` is a spooled line that was oversized or unparseable on replay;
  `spooled`, an event kept on disk for later replay, is not a loss)
  ([CONFIGURATION.md](../CONFIGURATION.md#auditsiem)).
- **Disk:** the audit trail dominates growth; watch the `postgres_data` volume and the
  host disk.

## 10. Upgrade and rollback

Back up first (step 8), edit the image tags in `docker-compose.yml` to the new release,
then `docker compose --profile tls pull && docker compose --profile tls up -d` (an image
tag that exists only on the host, such as one you built yourself, makes `pull` fail: leave
`pull` out and run `up -d`). Read the notes for your version jump
in [UPGRADING.md](../UPGRADING.md); rollback is a restore of the pre-upgrade backup.
Two things that surprised the v0.97.0 to `main` drill, with the evidence in
[upgrade-drill-v0.97.0-to-main.md](upgrade-drill-v0.97.0-to-main.md) (sections 3.2, 4.2 and 4.3):

- **Restoring with the older binary can be refused for a different reason than
  `--allow-rollback`.** A v0.97.0 binary restoring over a database that a later build has
  started against stops with `this binary's DEK rotation is older than the one this
  database's servers use: this database records DEK rotation protocol 5 ..., this binary
  implements 2` ([the row](../operator/startup-refusals.md#other-restore-and-backup-refusals--from-code); ADR-126; the recorded number is the one the build that served the database
  writes, 5 on `main` today), even with `--overwrite-existing --replace-existing-data
  --allow-rollback`, and it changes nothing. Do not retry with more flags. Restore the
  pre-upgrade archive into a fresh, empty data directory (SQLite) or a new, empty database
  (PostgreSQL) with the old binary, then run `admin verify-audit` with it. Data written after
  the backup is gone. Unlike the current build, the v0.97.0 binary refuses to restore when the
  config's `metrics_token_file` does not exist (`no such file or directory -- refused until
  the file is fixed`): create that `0600` file in the new directory first.
- **On SQLite, `--allow-rollback` is needed only if the restore refuses with the `BEHIND this
  host's own last known state` message**
  ([the row](../operator/startup-refusals.md#restore-older-than-this-hosts-own-history-rollback-protection)). The host's audit high-water witness advances only
  when a signed checkpoint is certified (the scheduler's first tick is 24 hours after a start;
  `keyorix audit checkpoint` forces one). A restore right after an upgrade, with no checkpoint
  since the backup, can therefore proceed without the flag, and after a checkpoint it is
  refused. PostgreSQL has no host witness file, so the flag is not asked for there unless you
  pass `--anchor-dir <dir>` (the directory your scheduled `export-checkpoint` of step 8 fills):
  then an archive behind the newest anchor is refused, naming the anchor file, until you pass
  `--allow-rollback` (ADR-129). The v0.97.0 binary has no `--anchor-dir`, so a rollback restore
  with it never reads your anchors: compare the archive with your newest anchor yourself. Do not
  read a restore that went through without the flag as proof that nothing was revoked since the
  backup.

## Binary-only variant (no published images)

Use this when the tag has no images on ghcr.io (v0.96.2 has none), or on a host without
Docker. It was run end to end on v0.96.2 with PostgreSQL 16 over TLS (about 7 minutes from
download to reading a secret back, with the PostgreSQL container already running).
The steps are those of [INSTALL-WITH-AI.md](../../INSTALL-WITH-AI.md) with three changes:

1. **Binaries instead of a build.** From the release page take `keyorix-server_linux_amd64`,
   `keyorix_linux_amd64` and `checksums.txt` (on an air-gapped host take
   `keyorix-server-airgap_linux_amd64` instead of the server, see
   [AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md)), check them with
   `sha256sum -c --ignore-missing checksums.txt` (macOS: `shasum -a 256 -c --ignore-missing
   checksums.txt`), and save them as `bin/keyorix-server` and `bin/keyorix`. Also take
   `checksums.txt.sig` and `checksums.txt.pem` (a release after v0.97.0 also has
   `checksums.txt.sigstore.json`: take it too) and verify the signature of `checksums.txt`
   ([operator/verifying-releases.md](../operator/verifying-releases.md), step 1): the checksum
   alone shows the download is intact, not that Keyorix's release workflow published it.
   On an air-gapped host, a release after v0.97.0 can be checked offline with the bundle:
   `keyorix verify-release` with `--trusted-root`, `--tag` and `--require-signature` (with
   it, a run that lacks `--trusted-root` fails instead of checking checksums only)
   ([Signature, offline](../operator/verifying-releases.md#signature-offline)); v0.97.0 has
   no bundle, so check its `.sig`/`.pem` pair with cosign on a connected host.
2. **PostgreSQL.** You provide an empty database, a role that owns it and a server
   certificate (the bundled container is not part of this variant). Run
   `admin init --storage-type postgres` (v0.96.3 and older do not have that flag and fail with
   `unknown flag`: run plain `admin init`, which creates `keyorix.db`, and delete `keyorix.db*`)
   and set a DSN, for example
   `dsn: "host=db.internal port=5432 user=keyorix dbname=keyorix sslmode=verify-full sslrootcert=/path/ca.pem"`.
   Keep the password out of the DSN and out of the environment: put it in a 0600 file and
   export `KEYORIX_DB_PASSWORD_FILE=secrets/db_password` for **every** `keyorix-server`
   command and for the service, next to `KEYORIX_MASTER_PASSWORD_FILE`. Details:
   [postgres-single-binary.md](postgres-single-binary.md).
3. **TLS.** On a release after v0.97.0, `admin init` with no `--certificates` and no terminal
   chooses a private CA for `localhost` on the loopback address, so a pilot that other hosts
   reach passes the names they type: `admin init --storage-type postgres --certificates private-ca
   --name keyorix.internal --root-key-export-path /media/usb/keyorix-ca/keyorix-root.key`, and
   exports `KEYORIX_CA_ROOT_KEY_PASSPHRASE_FILE` (a 0600 file) for the first start, which writes
   the encrypted root key there and prints the CA fingerprint. Clients trust
   `keyorix-server admin tls status --ca-pem > ca.pem` after comparing that fingerprint
   ([SELF_HOSTING.md](../SELF_HOSTING.md#single-binary-the-generated-certificate-and-the-private-ca)).
   `--certificates self-signed` (and v0.97.0 with no flag) writes `certs/server.crt` instead.
4. **Everything else is the same**: `admin encryption init`, `admin migrate` and
   `admin validate --posture` (expect `No deviations found.` on PostgreSQL with
   `verify-full`), the first start, `keyorix system init`, MFA enrolment, then steps 6 to 8
   of this page with `keyorix-server admin ...` in place of
   `docker compose run --rm backend ./keyorix-server admin ...` (stop the server first for
   everything except `admin backup`, which runs beside it on PostgreSQL).

**A restore rehearsal on another host** needs the files [INSTALL-WITH-AI.md](../../INSTALL-WITH-AI.md)
lists for a new install directory (`bin/`, `keyorix.yaml`, `certs/` on a self-signed install, `secrets/master_password`,
`secrets/metrics_token`) and, on PostgreSQL, three more: an **empty database** named in the
`dsn`, `secrets/db_password` (exported as `KEYORIX_DB_PASSWORD_FILE`, as for every `admin`
command) and the CA file the `dsn` names in `sslrootcert=`. Without the CA file `admin restore`
stops with `sslrootcert in storage.database.dsn: read CA file: open ...: no such file or
directory`; with all of them it ended `verify-audit on the restored database: VALID`.

The `keyorix` CLI keeps one credential file and one `ca_file` per operating-system user.
If you run a second instance on the same account (a restore rehearsal, say), run
`keyorix config set ca_file <its certs/server.crt, or its ca.pem on a private CA>` and `keyorix login` again before using
it; otherwise the CLI talks to the first instance or fails with
`tls: failed to verify certificate`.

## When something goes wrong

| Symptom | Where |
|---|---|
| Stack will not start, login refused, TLS or secrets errors | [SELF_HOSTING.md §9](../SELF_HOSTING.md#9-troubleshooting), [operator/j7-troubleshooting.md](../operator/j7-troubleshooting.md) |
| CLI cannot connect or log in | [REMOTE_CLI_TROUBLESHOOTING.md](../REMOTE_CLI_TROUBLESHOOTING.md) |
| Every admin is locked out | [operator/j5-lost-admin.md](../operator/j5-lost-admin.md) |
| Rotating the data key or the master passphrase | [operator/j6-key-rotation.md](../operator/j6-key-rotation.md) |
| Every setting and environment variable | [CONFIGURATION.md](../CONFIGURATION.md) |
