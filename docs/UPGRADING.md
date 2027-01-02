# Upgrading Keyorix

**How far this guide is exercised.** `scripts/release-qa/` holds scripted scenarios
for a fresh install, a SQLite lifecycle and the version-skip path onto PostgreSQL
(section 3), and `scripts/drills/` rehearses backup/restore and upgrades on a
throwaway instance. The rest of this guide is written from the code and the
changelog, not from a drill of every step. Read the release notes and take a backup
first.

## 1. Always back up first

Before any upgrade, take a full backup — database *and* encryption keys, both
required (the database without the keys is unreadable ciphertext; the keys
without the database are useless). See section 4 below for the current
backup command and format, and `docs/SELF_HOSTING.md` §5 for the
Docker-Compose/Postgres procedure.

```sh
keyorix-server admin backup --output backup-$(date +%F).tar.gz
```

To rehearse an upgrade first, on a throwaway instance with your old and new
binaries (SQLite or PostgreSQL), run `scripts/drills/upgrade.sh`; see
[operator/drill-upgrade.md](operator/drill-upgrade.md).

## 1a. Upgrading to v0.97.0: the path

Commands marked **UNVERIFIED** were not run in the v0.97.0 release QA; the others were
(release QA REL-V097-2, 2026-11-24: the locally built `make release` binaries and images of
the release commit, on a Linux VM, SQLite and PostgreSQL, from the published v0.96.3
assets). A second pass (UPGRADE-VERIFY-1, 2026-11-25) ran the statements that were then
marked **UNVERIFIED** on the published v0.97.0-rc.2 release artifacts (binaries, images and
charts, checksums checked; a Linux VM with SQLite and PostgreSQL, and kind); "run on rc.2"
below means that pass. v0.97.0 is the same code as v0.97.0-rc.2; only documents differ.
The checklist form of this section is
[operator/upgrade-checklist-v0.97.md](operator/upgrade-checklist-v0.97.md).

**From v0.96.x (v0.96.0 to v0.96.3): one hop.**

1. Read the table in §6k and fix the configuration first. These stop the new server
   from starting: a bootstrap token under 32 characters (§6g), `server.grpc.tls.auto_cert:
   true` (§6t), a weak SCIM token or an unneeded KMS context fallback (§6i),
   `session_replication_role` other than `origin` (§6n), a `*` inside a CORS origin
   (§6ze), `ssl_mode: verify-full`/`verify-ca` without `ssl_root_cert` (§2), two live
   projects whose names fold to the same value (§6zk), and a Shamir share file with the
   wrong owner or mode (§6zo). Run on rc.2: each of the eight was planted on its own on an
   instance made with v0.96.3 and the server refused to start with a message that names the
   setting; removing or fixing it let it start. SQLite ran the bootstrap token, `auto_cert`,
   SCIM, CORS, project-name and Shamir cases, PostgreSQL ran `session_replication_role` and
   `ssl_mode`, and the KMS case ran against a local KMS emulator, not a real cloud KMS. Two
   differences from the sentence above:
   - A weak SCIM token only **warns** on the first start of an upgraded install that already
     used SCIM (the ADR-112 grace period, §6i). It refuses from the start after that, on a
     fresh install, and always under 20 characters.
   - A Shamir share file with a loose **mode** is repaired and logged as `[FIXED]` while
     `security.auto_fix_file_permissions` is on (the generated config), and the server
     starts. The refusal of §6zo appears with the permission check or auto-fix off. A foreign
     **owner** refuses either way.
2. Back up **with the v0.96.x binary**, database and key files together (§1, §4). The
   archive is format v2 and carries its own wrapped DEK. A later `admin encryption
   rotate` (DEK) does not affect it. After `admin encryption rotate-kek` it still
   restores, **with the passphrase that was current when it was taken**: keep each old
   passphrase as long as you keep the archives that need it
   ([operator/j6-key-rotation.md](operator/j6-key-rotation.md#back-up-around-a-rotation)).
3. Stop **every** server and replica. v0.97.0 raises the compatibility floor to 3
   (§6q): once a v0.97.0 server has started on the database, no v0.96.x server starts on
   it again, so a mixed-version rolling upgrade is not possible.
4. Put the v0.97.0 binaries or images in place and start one server. Read the start log
   for refusals (`docs/operator/startup-refusals.md`) and warnings (§6zg).
5. Check the result: `keyorix audit verify --full` must print `Audit chain: VALID`
   (§6zc explains a plain `audit verify` that reads `NOT PROVEN` right after the
   upgrade), and your secrets must read back. Then start the other replicas.
6. Rollback is a restore of the step-2 backup with the v0.96.x binary (§7).

**From v0.95.x: two hops.** A skip over a minor is not supported before 1.0
([VERSIONING.md](VERSIONING.md)). Upgrade to v0.96.3 first with the steps in §2
(including "Upgrading Docker Compose or Helm from v0.95.x to v0.96.0"), start it once,
check `keyorix audit verify` (it must print `Audit chain: VALID`; the v0.96.3 CLI and server
have no `--full`, so use the plain form, or `keyorix-server admin verify-audit` with the
server stopped), take a new backup with v0.96.3, then follow the v0.96.x path above. A
v0.95.x backup restores directly into v0.97.0 (§4), but that is a restore, not an upgrade
of a running install. Run on rc.2, on SQLite and on PostgreSQL (an empty database each):
data and a login on v0.95.3, v0.96.3 started once on it, a backup with v0.96.3, then rc.2
started on the same data. `keyorix audit verify --full` printed `Audit chain: VALID`, the
secrets (one with three versions) read back, and the start-up log carried the lines this
guide names (the ADR-112 grace period, the key-set manifest adoption (§6za), the
deprecated-key warnings (§6zg) and, on PostgreSQL, `audit durability: standard` (§6c)).
The v0.95.3 backup also restored directly into rc.2 on both backends, printed
`Encrypted 1 notification channel URL(s)` and read back the data, while v0.96.3 refuses
that archive (`has column "url"`), as §4 says.

**Helm.** Chart `keyorix` 0.97.0 (`appVersion` 0.97.0). Use `helm upgrade
--reset-then-reuse-values` (§5). The chart refuses to render `server.replicas` above 1
without Secret mode (a `ReadWriteMany` keys volume is refused too), and rejects
`postgresql.settings.session_replication_role` (`docs/releases/v0.97.0.md`, "Helm"). With
an external PostgreSQL on `verify-full`, set `externalDatabase.sslRootCert` (or
`externalDatabase.caSecret`) in the same `helm upgrade`: chart 0.96.3 has neither value
(it can use `verify-full` only with a publicly trusted certificate), and without a CA the
upgrade fails at render and changes nothing. For the floor reason in step 3, scale a
multi-replica server to one replica, or stop the release, before the upgrade. Chart 0.96.x
always runs one server replica (strategy `Recreate`), so for a release that chart installed
there is nothing to scale down: the sentence is for a deployment you scaled by hand and for
rc.2 or later releases in Secret mode. Release QA ran `helm upgrade --reset-then-reuse-values`
from chart 0.96.3 (one replica, bundled PostgreSQL, `auth.existingSecret`) on kind: the data
read back and `keyorix audit verify --full` printed `Audit chain: VALID`. Run on rc.2, on kind:
- Chart 0.96.3 with an external PostgreSQL (TLS, `externalDatabase.sslMode: require`,
  `auth.existingSecret`) upgraded to chart 0.97.0-rc.2 with `--reset-then-reuse-values`: the
  data read back and `keyorix audit verify --full` printed `Audit chain: VALID`.
- `externalDatabase.sslMode=verify-full` without a CA failed at render (`externalDatabase.sslMode
  is verify-full but no CA is configured`); with `externalDatabase.caSecret.name` the server
  connected and the data read back.
- `server.replicas=2` without Secret mode failed at render (`server.replicas=2 needs Secret
  mode`). After moving the upgraded release's keys into a Secret as
  [multi-replica-keys.md](multi-replica-keys.md) describes, two replicas started, served the
  same data and accepted a write; scaling to one replica, to zero and back to two kept the data
  and `Audit chain: VALID`.
- The floor: a `helm rollback` to chart 0.96.3 after the upgrade started the 0.96.3 pod, which
  refused with `database declares a minimum compatible schema epoch of 3 (database schema epoch
  10)` and left the data untouched; `helm upgrade` to rc.2 then started normally.

Still **UNVERIFIED**: a rolling upgrade of a hand-scaled multi-replica v0.96.x deployment. It
needs a `ReadWriteMany` keys volume with a working `flock`, which kind does not provide.

**keyorix-operator chart: apply the CRD yourself.** The `KeyorixSecret` CRD changed
since v0.96.3 (the new `spec.onSuspend` field, and `secretKey` must be unique within a
CR). Helm installs `crds/` on the first install only and never upgrades it, so with a
plain `helm upgrade` the cluster keeps the old schema: the API server drops `onSuspend`
from every CR you apply, without an error, and does not enforce the uniqueness. Apply the
new CRD from the chart at the release tag before upgrading the operator release:
`kubectl apply --server-side --force-conflicts -f deploy/helm/keyorix-operator/crds/`
(from a checkout of `v0.97.0`). `--force-conflicts` is needed because Helm's field manager
owns the CRD it installed; without it the apply fails with `conflict with "helm" ...:
.spec.versions` and changes nothing. Release QA ran this on kind after a `helm upgrade` from
chart 0.96.3: the CRD had no `onSuspend` before the apply and had it after.

**Air-gapped.** Image `ghcr.io/keyorixhq/keyorix-server:0.97.0-airgap` (§6) or the
`keyorix-server-airgap_linux_<arch>` binaries, built with `-tags noaws,noazure,nogcp`:
the `aws-kms`, `gcp-kms` and `azure-kms` key providers and the cloud connectors are not in
them. Check the downloaded assets offline with `scripts/release/verify-release.sh
--offline` ([operator/verifying-releases.md](operator/verifying-releases.md)); backup and
restore are as above ([AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md)). The whole air-gapped
upgrade, from checking the files to the rollback by restore, is one procedure there
("Upgrading an air-gapped install from v0.97.0, with the way back"). Release QA ran
`scripts/airgap-e2e.sh` (`--network none`) against the image built with `BUILD_TAGS=noaws,noazure,nogcp`
and checked that the air-gapped binary's SBOM and build info list no cloud SDK. Run on
rc.2, in an empty network namespace: `verify-release.sh --offline --assets-dir <the rc.2
assets>` passed the asset list, the checksums of the 14 binaries and 15 SBOMs and the two
partial signature checks, SKIPped the cosign signature, the attestations, the CI evidence and
the registry checks, and ended `INCOMPLETE` (exit 2). It never ends in exit 0 offline: the
cosign check of `checksums.txt` needs the network (verifying-releases.md, "Air-gapped or
mirrored registries"). The tag-time signatures are the release assets `checksums.txt.sig` and
`checksums.txt.pem`; without them the run FAILs (`release.signature.files`), so run it on the
assets of the final v0.97.0 release, after the tag exists. A changed binary FAILs the checksum
check. The rc.2 air-gapped binary is built with `-tags=noaws,noazure,nogcp`, lists no cloud SDK
module (0, against 27 in the full server) and started and answered `/health` with no network.

## 2. Upgrading from v0.95.x → v0.95.2

(The steps are the same for every v0.95.x → v0.95.y upgrade, and for the Compose
and single-binary part of v0.95.x → v0.96.x; Compose and Helm have extra steps for
v0.96.0, see "Upgrading Docker Compose or Helm from v0.95.x to v0.96.0" below.)

This is the normal, in-place upgrade path: same major/minor line, schema
migrations run automatically and are additive.

```sh
# Docker Compose: docker-compose.yml pins the image tags, so edit the backend and
# web tags to the target release first (otherwise `pull` fetches nothing new)
docker compose pull
docker compose up -d

# Single binary
# stop the old process, replace the binary, restart
```

Confirm which build is installed with `keyorix-server --version` (or `keyorix-server
admin version`; in Compose, `docker compose run --rm backend ./keyorix-server
--version`): it prints the version, commit, build date and Go version, and needs no
config file.

**What you will see when moving a v0.95.3 install to v0.96.0 or later** (SQLite
single binary and Compose + Postgres): a secret written by v0.95.3 reads back
unchanged, `admin verify-audit` is VALID, and the first start logs
`ADR-112 grace period: security.require_mfa now defaults to true, but this is an
upgraded deployment` — MFA is not enforced yet, for a limited time (see
[MFA after an upgrade](#mfa-after-an-upgrade-the-grace-period-and-its-banner)
below), and `admin validate --posture` (run with the server stopped, like every
`admin` command) counts it as a deviation until the grace period ends or
`security.require_mfa` is set explicitly. Admins enrol with `keyorix mfa enroll`
/ `activate` (the v0.95.3 CLI has no `mfa enroll`, so use the new CLI) or the
web UI. Back up with the *old*
release's tooling before swapping: on the v0.95.3 Compose image
`admin backup` beside the live server fails with `failed to acquire the
encryption key lock`; stop `backend` and use `docker compose run` (see
SELF_HOSTING.md §5).

### MFA after an upgrade: the grace period and its banner

`security.require_mfa` is on by default (ADR-112). A **fresh** install enforces
it from the first start. An **upgraded** deployment whose config never set the
key gets a grace period instead (#2923), so nobody is surprised by a login they
cannot finish:

- **It starts** at the first start on a release that bounds it: the server
  records that moment in its database (`adr112.require_mfa.grace_started` in
  `system_metadata`), and every later start keeps it. Restarting does not reset
  it, and setting the system clock back does not extend it.
- **It ends** at the **first administrator MFA enrolment** (TOTP or a passkey,
  by any holder of a global admin role), or **30 days** after it started,
  whichever comes first. If an administrator already had MFA before the
  upgrade, it ends at the first check after the start. It ends while the
  server runs: no restart is needed, and once ended it never comes back.
- **During it**, users without a second factor sign in as before. The web UI
  shows a yellow banner on every page: *"Multi-factor authentication will be
  required in N days (on <date>, or sooner once the first administrator
  enrols)"*, with an **Enrol now** button that opens Profile → Security.
  `keyorix login` prints the same warning, and the server log has a
  `WARNING: ADR-112 grace period ... N day(s) left` line at start-up, once a
  day, and each time such a user signs in. `GET /api/v1/system/auth-config`
  reports `require_mfa: false` plus `require_mfa_grace {ends_at, days_left}`.
- **After it**, a user without a second factor who signs in is sent straight to
  MFA enrolment (Profile → Security in the web UI, `keyorix mfa enroll` then
  `keyorix mfa activate` on the CLI). They are **not locked out**: their
  password still works and the enrolment endpoints stay open; every other
  endpoint answers `403 MFAEnrollmentRequired` until they enrol. Personal
  access tokens and machine credentials are not affected. The server log says
  `ADR-112 grace period for security.require_mfa has ended (...)`.

What to do: have every administrator enrol now (the first one ends the grace
period for everyone, so tell your users before you do), then ask the other
users to enrol from the banner. To enforce immediately, set
`security.require_mfa: true`; to opt out visibly, set it to `false` (reported
by the posture check and logged at every start). Break-glass access is
unchanged. If every administrator is locked out of their second factor, use
`keyorix-server admin recover-admin` ([j5-lost-admin](operator/j5-lost-admin.md)).

**Your config is not changed.** From the release after v0.95.3, a *fresh*
`keyorix-server admin init` writes the secure baseline (TLS with a generated
self-signed certificate, rate limiting on, a generated `/metrics` token file;
see [CONFIGURATION.md](CONFIGURATION.md#the-generated-config-is-the-secure-baseline)).
An existing `keyorix.yaml` keeps its values, and re-running `admin init` next to
it generates nothing, so `admin validate --posture` keeps reporting the same
deviations until you set the keys listed in
[CONFIGURATION.md](CONFIGURATION.md#hardening-an-older-config-clearing-the-posture-report)
yourself. Scripts that ran `admin init` and then talked plain HTTP need
`admin init --dev` (relaxed, labelled DEV-ONLY) or the generated certificate
(`keyorix config set ca_file <path>`, `--ca-file`, `KEYORIX_CA_FILE`).

**PostgreSQL `ssl_mode: verify-full` (or `verify-ca`) now needs
`storage.database.ssl_root_cert`.** A config with a verifying mode and no CA
refuses to start (it used to connect and verify against `PGSSLROOTCERT`,
`~/.postgresql/root.crt` or the OS store, whichever the driver found). Before
upgrading, set `ssl_root_cert` to the CA's PEM file, or to `system` if the
database's certificate is publicly issued; with `dsn:`, add `sslrootcert=` to
the dsn instead. Helm: `externalDatabase.sslRootCert`. Check with
`keyorix-server admin validate --posture` (server stopped) after updating the
binary: a remaining problem is listed as a `database-tls` deviation. See
[CONFIGURATION.md](CONFIGURATION.md#postgresql-tls). `require` (the default)
is unchanged. A PostgreSQL connection-service file (`service=` in the dsn, or the
`PGSERVICE` environment variable) is refused too, because the file could set the
TLS mode and CA behind this check: move its settings into `storage.database`.
The refusal itself is covered by tests.

**PostgreSQL: two more TLS settings now refuse to start** (the server, and
every `admin` command that connects). (1) An `ssl_mode` outside `disable`,
`allow`, `prefer`, `require`, `verify-ca`, `verify-full` (it used to pass
validation and fail at the first connection); the same applies to the dsn's
`sslmode` and to `PGSSLMODE`. (2) `ssl_mode` set next to a `dsn` whose
`sslmode` differs or is missing (`ssl_mode` was silently ignored): put the
same `sslmode=` in the dsn, or remove `ssl_mode`. Check with `keyorix-server admin validate
--posture` after updating the binary. See
[CONFIGURATION.md](CONFIGURATION.md#postgresql-tls).

**PostgreSQL: a CA with `ssl_mode` allow/prefer refuses to start**
(PG-SSL-ROOT-CERT-1). The driver loaded the CA but never checked the server's
certificate against it. A CA file in `ssl_root_cert` (or `sslrootcert=` in a
dsn) with an effective sslmode of `disable`, `allow` or `prefer` (a dsn with no
`sslmode` is `prefer`) is refused, and so is `system` with `disable`. Before
upgrading, set `ssl_mode: verify-full` (or `sslmode=verify-full` in the dsn).
Helm: the same `externalDatabase.sslRootCert`/`sslMode` shapes fail `helm
template`. Walk-through: [operator/postgres-tls.md](operator/postgres-tls.md).

**Server image: `entrypoint.sh` is now the image's ENTRYPOINT** (it was its
CMD). `docker run <image> <command>` and `docker compose run backend <command>`
still run `<command>`, after the optional config copy (`KEYORIX_CONFIG_SOURCE`);
only an explicit `--entrypoint` bypasses it. Compose and Helm can opt into the
secure baseline: from v0.96.0 it is the default in `docker-compose.yml` and the
chart (`secureBaseline.enabled=true`; docs/SELF_HOSTING.md §7); it changes
`/metrics` (token required) and the backend's listener (TLS only).

Schema migrations run on boot. If a rolling multi-replica upgrade hits
`database schema epoch N is newer than this binary's schema epoch M`, that's
expected mid-rollout (see `docs/SELF_HOSTING.md` §9 troubleshooting table) —
not applicable to the bundled Helm chart, which is pinned to 1 replica.

### Upgrading Docker Compose or Helm from v0.95.x to v0.96.0

- **Compose: the secure baseline is now `docker-compose.yml`.** `docker-compose.secure.yml`
  and `keyorix.docker.secure.yaml` no longer exist; remove `-f docker-compose.secure.yml`
  from your commands. Pull the new `docker-compose.yml`, `keyorix.docker.yaml`,
  `deploy/compose/keyorix-backend.tls.conf` and `scripts/selfhost/` together and edit
  nothing else before `docker compose pull && docker compose up -d`. The backend then
  serves TLS on 8080 inside the compose network (web talks to it over verified
  HTTPS; the published port 8088 is unchanged), `/metrics` needs the generated token
  (`keyorix_tls` volume, `metrics_token`) and API rate limiting is on. Anything of
  yours that called `http://backend:8080` over the compose network must use HTTPS
  and trust `/app/tls/server.crt`.
- **Compose secrets stay `*_FILE` files** under `./secrets` (written 0640 by
  `scripts/selfhost/init-secrets.sh`; the containers join `KEYORIX_SECRETS_GID`).
  From an `.env`-based install run `./scripts/selfhost/init-secrets.sh --from-env .env`
  first. The server container runs as uid 1001 and refuses a group-readable secret
  file that uid 1001 owns: if your host user is uid 1001, hand the files to root
  (`sudo chown root:<your group> secrets/*`), as `scripts/demo/check.sh` does (#2973).
- **Helm: `secureBaseline.enabled` now defaults to `true`** (chart 0.96.0). An
  upgrade of a release that did not set it turns on TLS between pods, the
  `/metrics` token and rate limiting, and rolls the pods. Pin `image.tag` to
  v0.95.3 or older? Then set `secureBaseline.enabled=false`: those images cannot run it.
- **Helm with the bundled PostgreSQL: the data volume must change owner (uid 999 to 70).**
  The chart now runs the bundled Postgres as uid 70 (`postgresql.runAsUser`, the
  `postgres:15-alpine` user); v0.95.x charts ran it as 999 and own the existing data
  directory as 999. **Symptom if you skip this:** after `helm upgrade` the Postgres pod
  goes into `CrashLoopBackOff` on the existing volume (log:
  `initdb: could not access directory ".../pgdata": Permission denied`, or
  `data directory ... has wrong ownership`), and the server stays unready behind it.
  Run the upgrade with the one-time ownership migration:

  ```sh
  helm upgrade <release> <chart> --version 0.96.1 --reset-then-reuse-values \
    --set postgresql.migrateOwnership=true
  ```

  **Which flag.** Use `--reset-then-reuse-values` (Helm 3.14 or newer): it starts from
  the new chart's defaults, so every value added since your release is present, and
  then applies your previous values on top. Plain `--reuse-values` replaces the new
  chart's defaults with the values of your old release, so a value that did not exist
  then is missing. Chart **0.96.1 and newer** fills those in itself and works with
  either flag. Chart **0.96.0 does not** work with `--reuse-values` from a v0.95.x
  release (`nil pointer evaluating interface {}.enabled` at
  `.Values.secureBaseline.enabled`, and further missing keys behind it): upgrade
  straight to 0.96.1 or use `--reset-then-reuse-values`. On Helm older than 3.14,
  pass your values explicitly with `-f values.yaml` (no `--reuse-values`).

  The init container chowns the data volume to uid 70 (root with only `CHOWN` and
  `DAC_READ_SEARCH`, data volume only) and is a no-op on later starts. Once the pod is
  healthy you may unset it on the next upgrade (`--set postgresql.migrateOwnership=false`
  or drop it from your values); leaving it on is harmless. Alternatively keep running as the
  old owner with `--set postgresql.runAsUser=999` (needed for a Debian-based `postgres:*`
  image). A Pod Security "restricted" namespace rejects the init container. Rolling back
  to a 0.95.x chart afterwards needs the volume chowned back to 999. Details: §5
  "Bundled PostgreSQL uid". Compose volumes need nothing.

### Administrator MFA reset (schema epoch 8): before a downgrade

The next release adds `users.mfa_enrolment_required` and the `mfa_reset_requests` table
(`keyorix-server admin reset-mfa` and the two-admin `POST /api/v1/mfa-reset-requests`
flow, [lost-totp-runbook.md](operator/lost-totp-runbook.md) §4). Both are additive and the
compatibility floor stays at 3, so an older replica keeps booting during a rolling
upgrade. An older binary does not read either. A user who was reset but has not yet
signed in still has `password_reset_required` and a one-time password, which every
binary honours, but an older binary will not demand the new MFA enrolment. Before a
downgrade, cancel pending requests (`POST /api/v1/mfa-reset-requests/{id}/cancel`) and
make sure reset users have enrolled again.

### Upgrading Docker Compose from v0.96.x to the next release: Postgres over TLS

The bundled Postgres now serves TLS, and the server connects to it with
`ssl_mode: verify-full`. `ssl_mode: prefer` (the v0.96.0 `keyorix.docker.yaml`) fell
back to plaintext whenever the TLS attempt failed, and `admin validate --posture`
now counts that as a deviation (`storage.database.insecure_allow_plaintext_database_fallback`).
The stack's certificate is generated next to the other secrets, so the upgrade is
one extra command:

1. Back up first (section 1).
2. Pull the new `docker-compose.yml`, `keyorix.docker.yaml` and `scripts/selfhost/`
   together, and bump the image pins to the release that ships this change (the
   v0.96.0 server image does not know `storage.database.ssl_root_cert` and refuses
   the new `keyorix.docker.yaml`).
3. **Generate the Postgres certificate:** `./scripts/selfhost/init-secrets.sh`. It
   keeps every existing file (the database and master passwords must not change)
   and adds `secrets/postgres_tls.crt` and `secrets/postgres_tls.key`. It needs
   `openssl` on the host. If your host user is uid 1001, hand the two new files to
   root as for the others (`sudo chown root:<your group> secrets/*`).
4. `docker compose pull && docker compose up -d`. Postgres restarts once with
   `ssl=on`; the data volume is not touched, nothing is migrated, and the server
   reconnects over TLS.

Check it: `docker compose exec postgres psql -U keyorix -d keyorix -c "select ssl,
version from pg_stat_ssl s join pg_stat_activity a using (pid) where a.usename='keyorix'"`
shows `t` / `TLSv1.3` for the server's connections, and `docker compose run --rm backend
./keyorix-server admin validate --posture` (backend stopped) prints the database TLS
line `ssl_mode=verify-full -- encrypted; certificate chain and host name verified`.

Things to know:

- **No silent fallback.** If you skip step 3, `docker compose up` fails at once (a
  secret file is missing). If Postgres is started without TLS, or presents any other
  certificate, the server refuses to start (`tls error: server refused TLS
  connection`, or an x509 error) instead of connecting in plaintext.
- **The certificate is self-signed and pinned**: the server trusts that one file as
  its `ssl_root_cert` and checks that it names the host `postgres`, the same way the
  web container trusts the backend's generated certificate. There is no CA hierarchy.
  It is valid for about ten years and never leaves the compose network. To rotate it:
  delete both files, run `init-secrets.sh`, then
  `docker compose up -d --force-recreate postgres backend`.
- **Your own Postgres** (not the bundled one): keep your `keyorix.docker.yaml` edits.
  `ssl_mode: prefer` or `allow` is now reported by `admin validate --posture`; use
  `verify-full` with `ssl_root_cert` pointing at your CA (CONFIGURATION.md, "PostgreSQL TLS").
- Anything that connected to the bundled Postgres directly from another container
  (`psql` over the network, a backup job) still works: the server accepts both
  plaintext and TLS clients, and only the Keyorix server insists on TLS.

### Any v0.96.x install moving to the next release: two things you will see

Driven end to end on a v0.96.3 SQLite single binary and a v0.96.3 single binary on
PostgreSQL (DEMO-1, #3743): stop, back up with the old binary, swap the binaries,
start. Secrets, versions and the audit chain come through intact. Two things look
alarming and are not:

- **`keyorix audit verify` can say `NOT PROVEN` right after the first start** (non-zero
  exit): the new server has not finished a full re-walk of the chain yet, and plain
  `audit verify` only reports `VALID` once one has. v0.96.x kept no record of a full
  re-walk, so there is nothing to carry over. Releases after #3743 run the first
  re-walk at start (the log says `first tick in 0s`), so a chain of up to 100,000
  audit events reads `VALID` within seconds. A longer chain is re-walked over 7
  daily ticks. Until then, or on a release before that fix, run
  `keyorix audit verify --full` once: it walks the whole chain on the server and
  prints `Audit chain: VALID`, and later plain `audit verify` calls are `VALID` too.
  A post-upgrade check script should call `--full`. `NOT PROVEN` is never a broken
  chain: a break reads `BROKEN` and names the first bad event.
- **`WARNING: deprecated config key: "secrets.chunking"`** (and
  `"secrets.limits.max_secrets_per_user"`) on every start. The `keyorix.yaml` that
  v0.96.x's own `admin init` wrote contains both. No feature reads them today, so the
  server starts and runs normally with them present. The warning says they "will be
  rejected after the next minor release", so remove them now rather than at that
  upgrade. A config generated by the new release no longer contains them. Steps:
  1. Stop the server and keep a copy of the file (`cp keyorix.yaml keyorix.yaml.bak`).
  2. In `keyorix.yaml`, under the top-level `secrets:` key, delete the whole `chunking:`
     block (the `chunking:` line and its indented sub-keys) and the one
     `max_secrets_per_user:` line, which sits under `limits:`. Leave the other `limits:`
     keys and everything else in `secrets:` as they are. In the file v0.96.3's `admin init`
     wrote, `max_secrets_per_user` is the only key under `limits:`: the empty `limits:` line
     that is left is accepted (checked: the server starts with no warning), or delete it too.
  3. Start the server. Both warnings are gone from the log. If one remains, you edited a
     different copy of the file or a different `secrets:` section: search for the key
     name in the file the server reports loading.

## 3. Upgrading from v0.94.x or v0.93.x (version skip)

**What's actually been proven, and what hasn't:** an end-to-end harness
downloads the actual **v0.95.0** release binary, takes a backup with it,
carries that data onto v0.95.2 running against a real PostgreSQL 16
instance, and confirms secrets decrypt identically, the audit chain still
verifies, and authz answers are unchanged. That is a real, binary-level
proof — but it covers exactly one hop: **v0.95.0 → v0.95.2, on Postgres.**
It does **not** cover v0.94.x or v0.93.x as a starting point, and it does
not cover a SQLite-backed install skipping versions. If you're upgrading
from v0.94 or earlier, or on SQLite, there is currently no equivalent proof
— treat the single-hop path below as the only currently-substantiated
route, and open each intermediate release's own upgrade notes if in doubt.

**The mechanical shape that's been proven**: an old release's `admin
backup` writes the v1 (physical, SQLite-only) archive format. v1 can only
restore into SQLite, so getting an old SQLite-era install onto v0.95.2 on
Postgres is a 3-hop procedure, not a direct restore:

1. Restore the old binary's v1 archive into an **intermediate SQLite**
   database, using the `admin restore` of a v0.97.x binary or any earlier
   release that reads v1. Current releases refuse a v1 archive (section 4,
   6zzk), so this first hop needs that older binary.
2. Take a fresh v2 backup of that intermediate SQLite database.
3. Restore that v2 archive into the real Postgres target.

`admin backup` and `admin restore` have no flags for a database path or DSN: the
target is always the one the `--config` file names. So each hop uses its own
config (`intermediate.yaml`: `storage.type: sqlite` with its own `path` and key
paths; `target.yaml`: `storage.type: postgres` and an empty database), with the
same `KEYORIX_MASTER_PASSWORD` throughout:

```sh
keyorix-server admin restore --config intermediate.yaml --input old-v1-backup.tar.gz   # v0.97.x or older binary
keyorix-server admin backup  --config intermediate.yaml --output intermediate-v2.tar.gz # same older binary
keyorix-server admin restore --config target.yaml --input intermediate-v2.tar.gz        # the release you upgrade to
```

(An earlier revision of this page showed `--output-db`, `--db` and `--target-dsn`;
those flags do not exist. The second and third commands are exercised by
`scripts/drills/backup-restore.sh` for v2 archives, SQLite and PostgreSQL targets;
the v1 first hop has not been re-run since.) The restore needs the old install's
master passphrase and the same `dek_path`/`salt_path` in both configs; the target
database and key files start empty. `scripts/release-qa/scenario_version_skip_postgres.sh`
is the scripted form of this sequence.

If you're going from v0.94/v0.93 straight to v0.95.2, the same 3-hop shape
should still apply mechanically (v1 read support doesn't change), but that
specific starting point has not been run by anyone as of this writing.
**Recommendation:** upgrade to v0.95.1 first (a version with its own direct
RC verification), confirm the install is healthy, then upgrade again to
v0.95.2. Two proven single-version hops beat one unproven multi-version
skip.

## 4. Backup format: v1 vs v2

- **v0.95.2 writes only the v2 format.** `admin backup` produces the new
  backend-neutral, NDJSON/logical archive — there is no v1-output mode.
- **v1 archives are refused by current releases.** `admin restore` reads
  only v2 and refuses an archive in the retired v1 format with `backup
  archive "<path>" is in the retired v1 format, which this binary no longer
  reads ...`, changing nothing. A v1 archive carries no manifest signature,
  and the v1 reader was removed (KFZ-2026-186, section 6zzk). To use one,
  restore it with a v0.97.x or earlier binary into an intermediate SQLite
  database, take a v2 backup there, and restore that (section 3). v0.95.2
  and v0.95.3 still read v1; the design doc's "until 1.0" decision
  (`design-b3-backup-v2.md` §3.6 decision 3) no longer holds.
- **v2 supports PostgreSQL.** `admin backup`/`admin restore` now work
  against both SQLite and PostgreSQL targets, not SQLite-only as before.
- **The manifest signing key depends on the KEK, not on anything global.**
  The manifest is HMAC-signed with a key derived (via HKDF) from that
  specific archive's own KEK at the time the backup was taken. Restore
  unwraps the KEK from the **archive's own staged key files**, never the
  live target's — so an archive's manifest stays verifiable on its own
  terms regardless of what happens to the target's keys afterward.
- **What happens after `keyorix-server admin encryption rotate`:** this
  command rotates the **DEK** (the key that encrypts your data), not the
  KEK — the KEK is derived from `KEYORIX_MASTER_PASSWORD`. To change that
  passphrase use `keyorix-server admin encryption rotate-kek`
  ([operator/j6-key-rotation.md](operator/j6-key-rotation.md)); editing the
  variable by hand makes every stored secret undecryptable (see
  `docs/SELF_HOSTING.md` §4). Since the backup manifest
  signing key is HKDF-derived from the KEK alone — never the DEK — a DEK
  rotation does not change it, and does not retroactively affect any
  existing backup archive: an archive taken before the rotation carries its
  own pre-rotation staged key files and restores/verifies exactly as it did
  before, decrypting under the very same (unchanged) KEK. You do not need
  to re-take or migrate old backups because of a DEK rotation.
- **Tamper detection:** v1's archive-level checksums only catch corruption
  (a bad copy, a truncated transfer, bit rot) — anyone with write access to
  the archive can recompute them to match tampered content. v2's HMAC-signed
  manifest additionally requires the KEK-derived key to forge, so it closes
  that specific gap. v2 restore also fails closed on a **stale** backup by
  default: restoring an archive older than the target's own recorded audit
  high-water mark is refused unless you pass `--allow-rollback` explicitly. The
  witness behind that mark exists on SQLite only, and it advances only when a signed
  checkpoint is certified; PostgreSQL has none (section 7).
- **Restoring a v0.95.x backup into this release (#3452).** A backup taken
  by v0.95.2–v0.95.3 (the releases that write v2; v0.95.0 and v0.95.1 wrote v1,
  see above) restores directly, on SQLite and on PostgreSQL; no
  intermediate version is needed. Those releases stored a notification
  channel's webhook URL in plaintext (the `url` column); restore loads it,
  then encrypts it under the restored keys and clears the plaintext column
  before it finishes, printing `Encrypted N notification channel URL(s) ...`.
  If that step fails, the restore journal is kept and the server refuses to
  start: fix the cause and run `keyorix-server admin restore --recover`.
  Clearing the column does not erase the old bytes from the storage files:
  they stay in SQLite free pages and the WAL, or PostgreSQL dead tuples,
  until a VACUUM reclaims them. If those URLs carry credentials, run
  `VACUUM` on the restored database (SQLite: with the server stopped;
  PostgreSQL: `VACUUM FULL notification_channels` or `pg_repack`) before
  you put it back in service.
  Releases from v0.96.0 up to the one that carries #3452 refuse such an
  archive (`table "notification_channels" ... has column "url"`); restore
  it with this release or later instead. The archive file itself still
  holds the URLs in plaintext: keep it as protected as the database.

## 5. Helm-specific steps

- **Bootstrap token secret.** The chart generates and wires
  `KEYORIX_BOOTSTRAP_TOKEN` automatically (idempotent across `helm
  upgrade`) — the server requires this token to authorize `POST
  /system/init`. `NOTES.txt` prints the retrieval command for a manual
  `keyorix system init` if you need it.
- **Credentials are mounted files, not env vars (needs a server image that
  supports `*_FILE`, i.e. a release containing #2968).** The Secret is mounted
  at `/run/secrets/keyorix` and the pods read `KEYORIX_MASTER_PASSWORD_FILE`,
  `KEYORIX_DB_PASSWORD_FILE`, … (and `POSTGRES_PASSWORD_FILE` for the bundled
  Postgres). The Secret's keys are unchanged, so no Secret edit is needed. With
  `auth.existingSecret`, `helm upgrade` finds the optional
  `KEYORIX_ADMIN_PASSWORD` / `KEYORIX_BOOTSTRAP_TOKEN` keys in the live Secret
  by itself; when rendering with `helm template` or a GitOps tool that cannot
  look the Secret up, set `auth.existingSecretKeys.adminPassword` /
  `.bootstrapToken` to `true`. Prefer `helm upgrade --reset-then-reuse-values`;
plain `--reuse-values` works only from chart 0.96.1 on (it fails on 0.96.0 coming
from a v0.95.x release, see the v0.96.0 section above).
- **Docker Compose: credentials moved from `.env` to `./secrets`.** Run
  `./scripts/selfhost/init-secrets.sh --from-env .env` before `docker compose up
  -d` (details in `docs/SELF_HOSTING.md` §3); it keeps the same master and
  database passwords. The `tls` profile's Caddy now runs as non-root after a
  one-shot `caddy-init` chown of its volumes — no manual step.
- **Password-length gate.** The chart refuses to render if
  `auth.adminPassword` is under 16 characters. **Check your values file's
  `adminPassword` length before upgrading the chart** — a value that
  rendered before this release may now fail the chart render outright.
- **First-boot bootstrap retryability.** A password rejected at bootstrap
  (e.g. containing the admin username) no longer leaves the database
  half-seeded. The whole bootstrap runs in one transaction, so a rejected
  attempt writes nothing and retrying with a corrected password just works.
- **Bundled PostgreSQL uid (70 on the alpine image).** The chart now runs the
  bundled Postgres as the uid of its image, `postgresql.runAsUser` (default
  `70`, what `postgres:15-alpine` and `docker-compose.yml` use). Charts since
  v0.87.0 ran it as `999`, so a data volume they created is owned by `999`, and
  Postgres refuses to start on a data directory it does not own (the pod
  CrashLoops with `data directory ... has wrong ownership`). Pick one on the
  `helm upgrade` that introduces this chart:
  - `--set postgresql.runAsUser=999` -- keep running as the volume's owner (no
    change to the volume; a Debian-based `postgres:*` image also needs 999); or
  - `--set postgresql.migrateOwnership=true` -- a one-time, opt-in init container
    chowns the volume to `runAsUser`. It runs as root with only `CHOWN` and
    `DAC_READ_SEARCH`, touches only the data volume and only entries not already
    owned by `runAsUser`, and is a no-op on later starts (remove the flag again
    once migrated). A Pod Security "restricted" namespace rejects it. Rolling
    back to an older chart afterwards needs the volume chowned back to `999`.
  Compose volumes need nothing: the compose stack always ran as `70`.

## 6. Air-gapped image rename

The published air-gapped image tag is renamed from `keyorix-server-lean` to
`keyorix-server-airgap` **and moved onto the main `keyorix-server` image
repository as a `-airgap` tag suffix** — it is not a separate repository.
If you pull this image by tag in a CI pipeline, a compose override, or a
Helm values override, update both the repository and the tag shape before
your next pull.

```sh
# old
ghcr.io/keyorixhq/keyorix-server-lean:0.95.1

# new
ghcr.io/keyorixhq/keyorix-server:0.95.2-airgap
```

## 6a. BREAKING: the server now binds 127.0.0.1 by default

`server.http.host` and `server.grpc.host` now default to `127.0.0.1` (loopback
only) instead of every interface (#2939 / #2946). An install that keeps its own
config file with **no `host:` line** and is reached from another machine, a
reverse proxy on another host, or through a published container port stops
accepting those connections after the upgrade.

Add the bind address explicitly under `server.http` (and `server.grpc` if you
enable gRPC), then restart:

```yaml
server:
  http:
    host: "0.0.0.0"   # all interfaces; or a specific interface address
```

The shipped `docker-compose.yml` / `keyorix.docker.yaml`, the Helm chart and
`scripts/demo/up.sh` already set `0.0.0.0`; only configs you wrote or mounted
yourself need the line. The startup log prints the bound address, with a note
when it is reachable from the network.

## 6b. `environment:` in generated configs

`keyorix-server admin init` now writes `environment: production`, and
`admin init --dev` writes `environment: local` (#3217). **An existing config is
never rewritten** (`admin init` leaves it alone unless you pass
`--overwrite-existing`), so an upgrade changes nothing by itself. A config made
by an older `admin init` has no `environment:` line, and system info shows no
environment for it; add `environment: production` if you want the label.

Check one thing in configs you wrote yourself: the exact value
`environment: development` is not only a label. It replaces
`server.http.allowed_origins` with the localhost dev origins
(`http://localhost:3000`, `:5173` and the `127.0.0.1` equivalents). If a real
install says `development`, change it to `production` (or `staging`, `local`, …)
and restart.

## 6c. PostgreSQL: audit durability now defaults to `standard`

`storage.database.audit_durability` (ADR-112 Amendment 3) replaces
`storage.database.insecure_audit_skip_durable_sync`. **An existing PostgreSQL
install that sets neither key moves from `strict` to `standard` on upgrade:**
the audit row for a secret read is still committed before the secret is
returned, and a failed audit write still fails the request, but the commit no
longer waits for the disk sync, so an OS crash, power loss or PostgreSQL crash
can lose the last few hundred ms of audit entries (a tail, never a gap). A server process
crash still loses nothing, and secret writes, revocations and rotations still
commit durably. SQLite installs are unaffected: SQLite runs `strict` only.

To stay on `strict`, add one line under `storage.database` and restart:

```yaml
storage:
  database:
    audit_durability: strict
```

What you will see: the first start after the upgrade logs
`INFO: audit durability: standard (PostgreSQL default; committed before every
disclosure; ...; set audit_durability: strict to wait for the disk sync)`, and
the settings diff records `storage.database.audit_durability` changing from
`""` to `standard` in the audit trail. `admin validate` and
`GET /api/v1/system/info` (`security.audit_durability`) report the level.

The old key keeps working for one minor release, with a deprecation line at
start-up: `insecure_audit_skip_durable_sync: true` means `standard`, an
explicit `false` means `strict`. Setting both keys to conflicting levels
refuses to start. Replace it with `audit_durability`. `GET /api/v1/system/info`
no longer returns `security.audit_durable_sync_skipped` or
`security.audit_durable_sync_skip_not_in_effect_reason`, and the per-start
`admin.audit_durable_sync_skipped_at_startup` audit event is no longer written.

The behaviour is covered by
`TestAuditDurability_PostgresEndToEnd` and
`TestSecurityPostureSnapshot_AuditsAuditDurabilityLevelChange`.

## 6d. Refused secret-value reads are now audited

A refused native secret-value read (REST `GET /secrets/{id}?include_value=true`,
`/secrets/value`, render, copy, environment copy and clone, and gRPC
`GetSecretValue`) now writes a `secret.read` audit row with `success=false`,
`outcome=denied` and a `reason=` class (`forbidden`, `not_found`,
`outside_schedule`, `expired`, `suspended`, `max_reads_exhausted`,
`classification_gate`, `mfa_required`; a read that breaks is `internal_error`
with `outcome=failed`). Before, only federated (`connect.secret_read`) denials
were audited. API responses are unchanged. A burst is aggregated per principal,
reason, path and target (the first refusal at once, then one summary row per
60 seconds), so expect a somewhat higher audit volume under probing, and an
audit export or report that filtered on `event_type=secret.read` now also sees
`success=false` rows: filter on `success=true` for "secrets disclosed". The
dashboard read counts, top readers, billing machine reads and access-review
activity count only successful reads. The row is best-effort: if it cannot be
written, the refusal stands and the failure is logged.

## 6e. New opt-out: `storage.database.insecure_audit_skip_reads`

`storage.database.insecure_audit_skip_reads` (ADR-112 Amendment 4) defaults to
`false`, so an upgrade changes nothing. Do not set it unless you accept that
successful secret reads leave no audit row and no access-log row (writes,
authentication, denied reads, admin and break-glass actions are still audited;
read history, read counts, usage reports and anomaly detection do not see
reads). It is config-file only. When on,
every start logs a `WARNING` and writes `admin.audit_reads_skipped_at_startup`,
`admin validate` and `admin validate --posture` report a deviation,
`GET /api/v1/system/info` returns `security.audit_reads_skipped: true`, and the
web UI shows a banner that cannot be dismissed. It is independent of
`audit_durability` (§6c). See [`security/hardening-guide.md`](security/hardening-guide.md) §5b.

## 6f. New opt-in: `storage.database.single_writer` (PostgreSQL)

`storage.database.single_writer` defaults to `false`; with it off nothing changes
except that a start-up refuses while a single-writer server holds the database
and removes a fence one left behind. Turning it on declares this server the
database's only writer: it takes a per-schema advisory lock (a second server, a
server without the setting, and `admin --force` are refused while it runs),
installs triggers that refuse direct writes to the security tables from any
other session, and may then serve warm machine-token secret reads without
re-running the confirming statement. If the fence cannot be installed and
verified, the server refuses to start. Read [`single-writer.md`](single-writer.md)
(including the emergency procedure for a direct database change) before
enabling it, and check `GET /api/v1/system/info` (`database.single_writer`) and
`admin validate --posture` afterwards.

## 6g. BREAKING: a pinned `KEYORIX_BOOTSTRAP_TOKEN` must be at least 32 characters

The server now refuses to start when `KEYORIX_BOOTSTRAP_TOKEN` (or the file named by
`KEYORIX_BOOTSTRAP_TOKEN_FILE`) is set to fewer than 32 characters, with:

```
KEYORIX_BOOTSTRAP_TOKEN too short (min 32 characters): generate one with: openssl rand -hex 32
```

The bootstrap token is what authorises claiming the first admin over
`POST /system/init`, so a short or dictionary phrase (the old QUICK_START example
`choose-a-bootstrap-token` among them) let anyone who reached a fresh server guess
it. Leaving the variable unset is unchanged: the server generates a 256-bit token
and logs it. `admin init`, `scripts/selfhost/init-secrets.sh` and the Helm chart
already generate tokens of 32 characters or more.

What to do: if you pin the token yourself, replace it with
`openssl rand -hex 32` before upgrading. An already-initialised server never uses the
token again, so on such an install you can also simply unset it.

Not run against a release build. Proved on main by
`server/secret_file_test.go:TestResolveBootstrapToken_ShortPinnedTokenRefused` and, with a
server binary built from main on SQLite (the `e2e` build tag),
`scripts/e2e/bootstrap_token_strength_test.go:TestBootstrapTokenStrength_SQLite`.

`scripts/selfhost/init-secrets.sh --from-env` copies a `KEYORIX_BOOTSTRAP_TOKEN` from the
old `.env` into `secrets/bootstrap_token` unchanged. If that token is shorter than 32
characters the server will not start: replace the file's content with
`openssl rand -hex 32` before `docker compose up`.

## 6h. A database outage now rejects cached credentials (503)

Behaviour change, no setting. On an HTTP request whose credential is in the
server's ~30-second auth cache, the server re-checks the credential's
revocation state against the database (PAT, machine token, session and its
account, federated OIDC machine identity). When that read fails, the request is
now refused with `503 Service Unavailable`, `Retry-After: 2` and the message
"authentication temporarily unavailable, please retry". Before, the server
authenticated it from the cached login, which also kept a credential revoked
on another replica working during the outage. Expect brief database outages,
failovers and connection-pool exhaustion to show up as 503s on already
authenticated clients rather than only on new logins; make API clients, CI
jobs and agents retry on 503 (gRPC: `Unavailable`, unchanged). Nothing is
evicted, so requests are served from the cache again as soon as the database
answers. A session whose user row was deleted is now refused `401` on its next
request instead of being served until the cache entry expired. See
[`security/threat-models/authentication.md`](security/threat-models/authentication.md) AUTH-11.

## 6w. "Last used" in access recertification now means "within the review period"

The per-user "last used" of the project access review (and of the items a campaign
snapshots from it) used to be the user's most recent secret activity anywhere in the
audit log. It now looks back over the recertification period only,
`recertification.cadence_days` (default 90, at most 366). The meaning changes from
"no activity ever" to **"no activity within the last N days"**: a user whose last
activity is older than the period now shows no last use, so they read as dormant where
before they showed an old date. Expect more entries flagged dormant after the upgrade
if your cadence is shorter than your longest-idle users' last activity. Nothing is
deleted; raise `cadence_days` (up to 366) for a longer look-back.

- API: `GET /api/v1/projects/{id}/access-review` adds `activity_window_days`, and
  campaigns carry `activity_window_days`.
- Campaign CSV export: a new last column, `last_used_window_days` (a CSV parser that
  reads columns by position is unaffected; one that rejects extra columns is not).
  Campaigns opened before the upgrade say `all_history`: their `last_used_at` was
  computed over the whole log and stays as recorded.
- Dormant role grants (compliance posture, `dormant-access` control, digest) now use
  the same `cadence_days` as their threshold instead of a fixed 90 days (#3459). With
  the default cadence nothing changes. A shorter cadence flags more grants dormant, a
  longer one fewer; no stored data changes.
- The `dormant-access` control and the digest say "no use in the last N days", where N is
  that same window (`cadence_days`, 90 by default); they used to say a fixed "90 days".
- The campaigns table gets one column, `activity_window_days`, added automatically at
  start-up (nothing to run); a rollback to the previous binary ignores it.

Details: [recertification-activity-window.md](recertification-activity-window.md).

## 6q. Compatibility floor 3: v0.96.x cannot run against an upgraded database

This release raises the schema compatibility floor to 3 (ADR-101); its schema epoch
is 9 (epochs 4 to 9 are additive and leave the floor at 3; see 6o.1 for epoch 5, 6z for
epoch 7 and "Administrator MFA reset" in section 2 for epoch 8;
`internal/storage/factory_schema_epoch.go` lists each).
Once a server of this release has started against a database, a v0.96.x (epoch 2)
binary refuses to start on it: `database declares a minimum compatible schema
epoch of 3 (database schema epoch 10)`. That is deliberate. Two formats v0.96.x cannot handle are now in the
database:

- **The v2 audit retention anchor (#3258).** v0.96.x reads it as malformed, so its
  `GET /audit/verify` reports the chain broken. Worse, its audit purge would write
  a v1 anchor, which drops the cumulative purged count for good (`/audit/verify`
  then says "truncated" and `POST /audit/checkpoint` answers 409; #3359).
- **`secret_nodes.suspend_clear_synced_copies` (#3215).** A v0.96.x resume left the
  marker set, so its next plain suspend made the operator and k8s-sync clear the
  synced Kubernetes copies (#3362).

**There is no rollback to v0.96.x once a server of this release has started against a
database.** The floor is recorded in the database and nothing lowers it, so a v0.96.x binary
stays unable to start on it. To go back, restore a backup taken before the upgrade (data written
since is lost); do not edit the epoch by hand.

The floor only stops v0.96.x servers from **starting**. For v0.96.x replicas still
running during a rolling upgrade, PostgreSQL triggers installed by the migration
cover the same two cases. An older binary's purge over a v2 anchor is refused and
rolled back whole, so nothing is deleted. Any status change away from `suspended`
clears the marker, whichever binary writes it.

Rolling upgrade from v0.96.x with several replicas:
[SELF_HOSTING.md, "Running more than one replica"](SELF_HOSTING.md#running-more-than-one-replica).
In short:

- let the rollout finish;
- don't run `POST /api/v1/admin/jobs/purge-audit-logs` until it has finished, because a
  request that lands on an old replica fails;
- expect `GET /audit/verify` on old replicas to report "broken" after a purge until
  they are replaced;
- don't suspend secrets with "also clear synced Kubernetes copies" until it has finished:
  a v0.96.x replica ignores that option and suspends without clearing the copies. Repeat
  any such suspend once every replica runs this release.

Trigger definitions on PostgreSQL (rules for any rolling upgrade, #3717). The server
watches two sets of PostgreSQL triggers (the role-permission generation triggers and the
`secret_nodes` cache-epoch trigger) and restores them if they change outside a release.
Each function carries a definition version in its `COMMENT`. Both are at version 1 today,
so the rules bind a release that changes a definition. SQLite does not have these triggers.

- **Do not skip a trigger-definition version in a rolling upgrade.** A replica leaves a
  definition that is exactly one version ahead of its own in place (for at most 24 hours
  per running replica) and treats any other difference as tampering. A jump of two or more
  versions is read as tampering by the older replicas (`reason="tamper"`, restored,
  caches flushed), which is how it behaved before version markers existed: the two sides
  ping-pong for the length of the rollout. Step through each release that changes a
  definition.
- **Finish a rolling upgrade that changes a definition within 24 hours.** After that a
  replica still running the older release stops accepting the newer definition, logs it
  as a forged marker, restores its own, and the new replicas restore theirs on their next
  tick.
- **A release must not change the set of trigger names of a target.** It may change the
  body, the settings and the shape of the existing triggers; adding or removing a trigger
  name needs a new function name (see "Definition versions" in
  [design/trigger-rowdigest.md](design/trigger-rowdigest.md#definition-versions-3717)).
- **Metrics: `keyorix_role_permission_generation_tamper_total` and
  `keyorix_secret_node_cache_epoch_tamper_total` carry a `reason` label.** `tamper` is a
  change outside any release (restored); `newer_definition` is a newer release's
  definition read during a rolling upgrade (left in place, logged hourly, not a
  `SECURITY` line). A query or alert on these counters written without the label still
  matches both series, so it now also counts `newer_definition` during a rollout: select
  `{reason="tamper"}` for tampering and expect `{reason="newer_definition"}` to move while
  a rolling upgrade changes a definition (see
  [operations/metrics.md](operations/metrics.md)).

Releases before v0.96 (v0.93 to v0.95.x) predate both formats too, and are refused as well,
by their older check: `database schema epoch 10 is newer than this binary's schema epoch 1`.
`internal/storage/factory_schema_epoch_pre3258_refusal_test.go` pins both refusals with
copies of the released start-up checks, on a fresh database, the real v0.95.0 upgrade
fixture and a database a v0.96.x server left behind. A real v0.96.3 rollback transcript is
in [operator/startup-refusals.md](operator/startup-refusals.md#database-declares-a-compatibility-floor-above-this-binary).

Rollback across this release needs a restore (section 7). Proved with a real v0.96.1
binary against a database a current server had migrated (PostgreSQL, natively, not a
container or Kubernetes) by `scripts/e2e/mixed_version_test.go:TestMixedVersion_RollingUpgrade_Postgres`
(`e2e` build tag; CI does not run it yet) and, on SQLite in the default test run, by
`internal/storage/factory_schema_epoch_v096_refusal_test.go` (a v0.96.x epoch against a
database this build migrated; red when the floor is lowered to 2). Not checked: a container
image, Helm, or a second replica on another host (**pending e2e VM**).

## 6r. "Last used" / "last seen" are written in the background

`last_used_at` on personal access tokens and machine credentials, and
`last_seen_at` on sessions, are no longer written by the request itself. Each
server records uses in memory and writes them at most once per credential every
30 seconds, and on a graceful stop. Nothing to configure. What you may notice:
a token's first use can take up to about 30 seconds to show in the PAT list,
the machine token list or My Account → Sessions (before, the first use showed
at once and later ones could already lag by 30 seconds). A server killed
without a graceful stop loses up to 30 seconds of these stamps. With several
replicas each writes its own observations and the stored value only moves
forward. No access decision uses these columns; the stale-credential and
hygiene reports work in days. When a flush fails or times out (database
overload), the next one backs off exponentially, 1 s doubling to a 60 s ceiling
with jitter, so under sustained database trouble the wait between attempts is
30 to 60 s, longer than the normal 30 s. Details: [`specs/last-used-coalescing.md`](specs/last-used-coalescing.md).

## 6j. First start after the upgrade: recover-admin alerting reads the audit history once

The recover-admin alert (`admin.recover_admin` use is always notified to your
notification channels) now remembers how far through the audit table it has looked,
instead of re-reading the whole table every 10 minutes. Where the first pass starts
depends on whether the install already has a stored mark (the system metadata key
`recover_admin_alert_last_notified_id`). The previous version wrote that mark only when
it found an `admin.recover_admin` event, and set it to the id of the last event it
notified. So, on the first start of this version:

- **(a) A fresh install** has no mark and a tiny audit table. The first pass starts at
  id 0 and reads a few rows in one window; on a completely empty table it reads nothing
  and writes no mark until the first audit row exists. There is no noticeable cost.
- **(b) An existing install that never notified a recover-admin use** also has no mark,
  because the previous version never wrote one. Nothing marks how far it had looked, so
  the first pass **reads the audit table from its first row to its last, once**, in
  windows (this is the one-time cost described below). The same happens if the stored
  value is not a valid integer: it is treated as no mark.
- **(c) An existing install that notified before** has a mark: the id of its last
  notified event. It resumes from there, not from 0: the first pass reads only the rows
  after that id, up to the end of the table, in the same windows, and does not notify
  those earlier events again. How long that takes depends on how many rows were added
  since that event, which on an install whose last recover-admin use was long ago is
  most of the table.

Either way, once the pass has finished the mark is the highest audit id examined.
The three starts are pinned by `TestRunRecoverAdminAlerting_FirstStartAfterUpgrade`
(`internal/core/recover_admin_alert_first_start_test.go`); the resume cursor and the
invalid-mark case also by `TestRunRecoverAdminAlerting_ResumesFromHighWaterMark` and
`TestRunRecoverAdminAlerting_CorruptMarkTreatedAsZero`.

What bounds it, from the code (`internal/core/recover_admin_alert.go`):

- The scan walks the audit ids in windows of 100,000 ids (about 100,000 rows, as audit
  ids are dense). Each window is its own short read, so no long read snapshot is held
  (on SQLite that would otherwise hold back the WAL checkpoint).
- The whole catch-up runs in that one pass: it is `ceil(audit rows / 100,000)` windows
  back to back, not one window per 10-minute tick. Time grows with the row count; it
  is a one-time cost, and it runs in the background scheduler, not in the start-up
  path, so the server answers requests while it runs.
- It is resumable. The position (the system metadata key
  `recover_admin_alert_last_notified_id`) is saved after every window, so a restart or
  a handover to another replica continues from the last finished window, not from the
  beginning. Stopping the server mid-scan loses at most the window in flight.
- Afterwards every run reads only the rows added since the previous run.
- A pass alerts on at most 200 `admin.recover_admin` events at a time; if a window holds
  that many, the pass stops there and the next tick (10 minutes later) continues. This
  needs 200 unnotified uses of recover-admin, so it does not happen in normal operation.
- Nothing is deleted or changed in the audit table. An install that already notified
  recover-admin uses keeps its saved position, so those events are not notified again.

The "last used" lookups of the access recertification are not part of this scan: they
have no first-run pass. Each lookup reads only the review period, at most 366 days,
through the `(project_id, event_time)` index (see 6w), so their cost follows the size
of that window for the project, not the size of the whole audit table.

## 6k. v0.97.0: breaking changes at a glance

Read this table, then the sections it points to, before upgrading to v0.97.0.
Every row below is merged on main and its section was re-checked against the merged
code. The checklist to follow is
[operator/upgrade-checklist-v0.97.md](operator/upgrade-checklist-v0.97.md).

| Change | Section |
|---|---|
| CLI refuses secrets given as flags (#3325) | §6l |
| CLI exit codes 2 to 6 (#3316) | §6m |
| `session_replication_role` must be `origin` (#3366) | §6n |
| Grants fail closed when the audit row cannot be written; break-glass goes degraded (#3367) | §6o, §6o.1 |
| Audit list paging limits, listener limits, refused-read status codes, 503 on a database outage | §6p |
| `KEYORIX_BOOTSTRAP_TOKEN` shorter than 32 characters refused (#3341) | §6g |
| `server.grpc.tls.auto_cert: true` refused (#3365, AUTH-2) | §6t |
| `mfa.failed` and other `*_failed` audit rows stored with `success=false` (#3365, AUTH-2) | §6u |
| Compatibility floor 3: a v0.96.x binary cannot start on an upgraded database; rollback is a restore (#3364) | §6q, §7 |
| Weak SCIM token and an unneeded KMS context fallback refused at start-up (#3397, #3398) | §6i |
| `audit_durability` defaults to `standard` on PostgreSQL (#3268) | §6c |
| `ssl_root_cert`, the `ssl_mode` allowlist, Compose Postgres over TLS (#3162, #3189, #3203) | §2 |
| CLI: webhook URLs refused as `--url` (CLI-UX-2) | §6x |
| SECURITY: audit Vault access migrated with `keyorix-migrate` v0.96.0 to v0.96.3 (`vault audit-access`) | §6y |
| Roles carry an assignable scope; API clients that grant a new role without `project_id` get 400 (added in schema epoch 7, #3546) | §6z |
| PostgreSQL: the server checks it holds the database's DEK; upgrade every replica before the next DEK rotation (#3344) | §6s |
| SCIM no longer creates or manages `sso:` accounts (#3493) | §6v |
| "Last used" in access recertification means "within the review period" (`recertification.cadence_days`) | §6w |
| The key-set manifest: the first start adopts your key files (#2900) | §6za |
| `admin backup` refuses after an interrupted or unfinished key rotation (#4104, #4105) | §6zb, §6zr |
| `audit verify` reads `NOT PROVEN` right after a v0.96.x upgrade until the first re-walk | §6zc |
| Boot failures exit 78 or 75; the shipped systemd unit stops restarting on 78 | §6zd |
| A `*` inside a CORS origin refuses to start (#4382) | §6ze |
| Dynamic-secret `admin_dsn` options naming a server file; MongoDB `tlsInsecure`, Redis `skip_verify`, MySQL `compress=true` | §6zf, §6zi, §6zl, §6zj |
| PostgreSQL and MySQL dynamic-secret `admin_dsn`s must verify the server certificate (`sslmode=verify-full`, `tls=true`); stored configs keep issuing with a WARNING for this release (#4374) | §6zt |
| Config keys that are ignored today and rejected after the next minor release | §6zg |
| The legacy roles can no longer be granted on a project (#3605) | §6zh |
| Project names are unique ignoring case and Unicode normalization (schema epoch 10) | §6zk |
| Relative key paths are resolved from the config file's directory (#4249) | §6zm |
| Setting a member's roles needs authority over every requested role | §6zn |
| A Shamir share file with the wrong owner or mode stops the server | §6zo |
| SQLite accepts `audit_durability: standard` (read audits only) | §6zp |
| Outbound webhooks to 100.64.0.0/10 (CGNAT) are refused | §6zq |
| Restore over a populated database needs `--replace-existing-data`; `total_reads` is opt-in on the versions listing; `::ffff:` proxy and allowlist entries; restricted PATs cannot mint machine tokens; k8s-sync rejects unknown config keys | §6zs |

Each heading number in this document is unique. The sections are not in alphabetical
order because they were added by different pull requests; look a section up by its
number. No Helm value was renamed or removed in this window; the chart's new values
are additive (see `deploy/helm/keyorix/values.yaml`).

## 6l. BREAKING: secrets are refused as CLI flags

`keyorix` no longer accepts a secret on the command line, where it shows in
`ps`, in shell history and in CI logs. These 15 flags are refused by default,
hidden from `--help`, and the command fails (exit code 2) with a message that
names the flag and the safe form. The value is never echoed.

| Flag | Use instead |
|---|---|
| `login --password`, `mfa activate --password` | `KEYORIX_PASSWORD` or `KEYORIX_PASSWORD_FILE`, or the prompt |
| `login --mfa-code`, `mfa activate --code`, `mfa stepup --code` | `KEYORIX_MFA_CODE` or `KEYORIX_MFA_CODE_FILE`, or the prompt |
| `change-password --current-password`, `--new-password` | `KEYORIX_CURRENT_PASSWORD`, `KEYORIX_NEW_PASSWORD` (each with `_FILE`), or the prompt |
| `system init --admin-password`, `--bootstrap-token` | `KEYORIX_ADMIN_PASSWORD`, `KEYORIX_BOOTSTRAP_TOKEN` (each with `_FILE`); the admin password may also be left to the prompt, the bootstrap token has no prompt |
| `user create --password` | `KEYORIX_INITIAL_PASSWORD`, the prompt, `--setup-link` or `--one-time-password` |
| `secret create --value`, `secret update --value` | `--from-file <relative path>`, `--from-file -` (stdin), or `--interactive` |
| `secret rotate --value` | leave it out: hidden prompt, or stdin when piped |
| `notification channel add --url`, `notification channel update --url` | `--url-file <relative path>` or `--url-file -` (stdin); see 6x |

What to do:

1. Find the scripts: `rg -n -- '--(password|mfa-code|current-password|new-password|admin-password|bootstrap-token|value|url)\b|mfa (activate|stepup).*--code' <your repos>`.
2. Move each to the safe form above. A secret in an environment variable is
   still visible to the same user's other processes, so prefer `_FILE` (mode 0600)
   or stdin in CI.
3. Until that is done, `KEYORIX_ALLOW_INSECURE_SECRET_FLAGS=1` turns the refusal
   back into the old warning. It is a migration aid named in the error, not a
   feature; do not leave it in production scripts.

The server and the REST/gRPC APIs are unchanged: only the CLI refuses. The two
`notification channel ... --url` rows were added after the first version of this
refusal, because a webhook URL carries its token in the path.

Not run against a release build. Proved on main by `cli/cmd/secretflags_test.go`
(`TestRefusedSecretFlagsAreRefused`, one case per row above, and
`TestSecretFlagsAreAllClassified`), and by
`scripts/e2e/journeys/journey_cli_secret_flags_test.go:TestJourney_CLISecretsNeverOnTheCommandLine`
(the built CLI against a built server on SQLite, `e2e` build tag). All three were run
for this entry.

## 6m. CLI exit codes 2 to 6 (#3316)

Before, every CLI failure exited 1. The CLI now exits with a code that says why
(the table is in `keyorix --help`):

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | the request was refused or failed (conflict, validation error, server error) |
| 2 | usage error: unknown command, bad or missing flag or argument |
| 3 | not logged in, or the session was rejected (HTTP 401): run `keyorix login` |
| 4 | permission denied (HTTP 403) |
| 5 | not found (HTTP 404) |
| 6 | the server could not be reached (network, TLS certificate refused, redirect) |

What to check: a script that tests `[ $? -eq 1 ]` (or `== 1`) for "failed" stops
matching; test `-ne 0`, or branch on the codes you care about (retry on 6, re-login
on 3). Scripts that only test for non-zero are unaffected. Two related changes:
a mistyped subcommand of a group (`keyorix secret lst`) used to print help and
exit 0, and now exits 2; a stray positional argument on a command that takes none
(`keyorix secret get 42`) is refused instead of ignored. A panic prints a one-line
internal error; the stack trace needs `KEYORIX_DEBUG=1`.

## 6n. BREAKING: PostgreSQL `session_replication_role` must be `origin`

With `session_replication_role = replica` PostgreSQL fires no ordinary trigger, so
the trigger that stamps the secret read cache did not run and a suspended secret
could still be read as active. The trigger is now installed `ENABLE ALWAYS`
(the migration converts the existing one) and **the server refuses to start unless
its own database sessions report `origin`**; `admin` commands that open the
database through the same code refuse too (the DEK rotation sweep, backup, restore,
migrate and the other commands that call `storage.OpenGormDB` or `CreateStorage`;
the `verify-audit` reader opens PostgreSQL by its own path and does not check). The
refusal comes from the effective value, so it catches every source: the server
default, `ALTER DATABASE ... SET`, `ALTER ROLE [IN DATABASE] ... SET`, `PGOPTIONS`
and a DSN startup option.

Before upgrading, on the database the server uses:

```sql
SHOW session_replication_role;   -- as the server's database user; must print: origin
SELECT d.datname, r.rolname, s.setconfig
  FROM pg_db_role_setting s
  LEFT JOIN pg_database d ON d.oid = s.setdatabase
  LEFT JOIN pg_roles r ON r.oid = s.setrole
 WHERE s.setconfig::text LIKE '%session_replication_role%';
```

If a row comes back, remove it: `ALTER DATABASE <db> RESET session_replication_role;`
or `ALTER ROLE <role> [IN DATABASE <db>] RESET session_replication_role;`. Remove the
setting from `postgresql.conf`, from `PGOPTIONS` and from any `options=` in the
`dsn` as well. A migration or bulk-load tool that sets `replica` must use its own
role and database user, not the server's. Helm: `postgresql.settings.session_replication_role`
is refused by the template and by `values.schema.json`.

The same PR also fixes nested named locks that could stall every named lock on a
replica (#3358), with no configuration change.

Not run against a release build. Covered on main (PostgreSQL) by
`internal/storage/postgres_replication_role_postgres_test.go:TestCreateStorage_Postgres_RefusesNonOriginReplicationRole`
and `internal/storage/store/secret_node_cache_epoch_replication_role_postgres_test.go:TestSecretNodeCacheEpoch_ReplicaRoleWriter_StillMovesStamp_Postgres`.
Both need a database role that may `SET session_replication_role`
(`internal/testutil/pgpriv/pgpriv.go`): they skip without one and fail instead of
skipping when `CI=true`, so only a run as a superuser role proves them. With the
sandbox's non-superuser PostgreSQL role (2026-11-06) both skipped, and PostgreSQL
itself refused that role even a `session_replication_role` startup option in the DSN
(`permission denied to set parameter`), so no case of either has run here. The two
statements above ran there: on a database with no setting `SHOW` printed `origin` and
the query returned no rows.

## 6o. Grants fail closed without their audit row (#3367)

A role grant, credential or other access-granting change used to commit first and
write its audit row afterwards, so a crash or a refused audit append between the
two left a grant with no record. These changes now write the audit row in the same
database transaction (SQLite and PostgreSQL): if the row cannot be written, the
change is rolled back and nothing changes. Covered: role grants (direct, JIT, SSO-mapped,
project member add, access-request approval), group role grants and membership,
role and permission definitions, break-glass activation (but see 6o.1: when the
audit log refuses it, it now commits degraded with an owed record instead of
failing), secret shares and ACL
grants, machine identity create, token issue and rotate, PAT create, user create
(setup link, one-time password), project and environment create, SoD policy create
and delete. The inventory is `docs/specs/security-mutation-audit-inventory.md`.

**What the caller sees.** The core error is `could not record the change in the audit
log; nothing was changed, retry` (`core.ErrMutationAuditUnavailable`). The REST mutation
handlers map it (`sendAuditUnavailable`, `server/http/handlers/audit_unavailable.go:33-44`)
to **HTTP 503** with a `Retry-After: 5` header and the stable code `audit_unavailable`
in the envelope's `error` field (`{"success":false,"error":"audit_unavailable","code":503,
"message":"could not record the change in the audit log; nothing was changed, retry"}`).
The message is the sentinel's fixed text, never the underlying storage error, which is
only in the server log. gRPC answers `Unavailable` with the same text
(`server/grpc/services/audit_unavailable.go:35-42`). Nothing was committed, so the same
request is safe to repeat after a short pause. Clients should branch on the code
`audit_unavailable`, not on the message. The mapping is in the handlers of the covered
operations (group, role, project, user, token, share, machine-identity and the other
mutation handlers; 27 handler files call it), and the over-the-router test drives it for
group, role and project create. A mutation handler without the mapping would still
answer its generic 500, and any other 500 on a call that creates a user, token or grant may
have committed: before retrying a 500 (not an `audit_unavailable` 503), check that the
object or grant does not already exist, or a blind retry can create a second credential.
The other 503 on these paths is `503 MutationPartiallyApplied` (`mutation_partially_applied`,
gRPC `Unavailable`), for a request that both narrows and widens access (a user deactivated
and renamed in one call, a role update that removes and adds permissions): the narrowing
part is applied, the rest is not; the same request is safe to repeat.

Revocations (role, share, ACL, token, session removal, suspend, delete) are
unchanged on purpose: the audit log never blocks them. Their audit row is now owed in
the same transaction (`pending_audit_events`) and appended after the commit, so a refused
append or a crash no longer loses it.

What to do: nothing in the configuration. Operationally, a healthy audit path is
now a precondition for granting access (break-glass excepted, see 6o.1). Before upgrading, run `keyorix-server admin verify-audit` and check
database health and free disk space, and make sure automation that creates users,
roles, shares or tokens retries `503 audit_unavailable` after the `Retry-After` pause, and
retries any other 500 only after checking that the object does not already exist (see above).

Not run against a release build. Proved on main (SQLite) by
`internal/core/security_mutation_audit_tx_test.go:TestSecurityMutationAudit_RowExistsIffMutationCommitted`,
`TestWithAuditedMutation_NoRowFailsClosed`, `security_mutation_audit_direction_test.go`,
`audit_split_test.go:TestMixedRequestSplit_NarrowingNeverBlockedRemainderFailsClosed` and
`break_glass_degraded_test.go` (all run for this entry; the PostgreSQL legs need
`KEYORIX_TEST_PG_DSN` and were not run). The HTTP 503 `audit_unavailable` answer is proved by
`server/http/audit_unavailable_router_test.go:TestAuditOutage_MutationsAnswerRetryable503_OverTheRouter`
(run for this entry, SQLite, passed).

## 6o.1 Break-glass works while the audit log is down (degraded mode)

Break-glass activation no longer fails when the audit log refuses its rows (#3367 made
it fail closed). It now commits **degraded**: the activation, its role grant and an
owed-audit record of each refused row (`pending_audit_events`) in one transaction,
never one without the other. A degraded activation:

- expires after the new `break_glass.degraded_ttl` (default **15m**; never longer than
  the lifetime the same request would get normally, so a larger value changes nothing);
- is logged at ERROR (`SECURITY: break-glass activation N is DEGRADED`), counted in the
  new metric `keyorix_breakglass_degraded_activations_total`, notified to the project's
  admins, and shown to administrators in a red web banner and in
  `GET /api/v1/system/info` → `security.break_glass_degraded`;
- carries `"degraded": true` (and later `audit_settled_at`) in the HTTP and gRPC
  activation; its review is mandatory at once (posture deviation with no grace window).

The existing owed-audit backfill writes its rows into the audit chain, with their
original event times, once the audit log recovers, and marks it settled.
`keyorix-server admin verify-audit` now has an "Owed break-glass audit records"
section (`owed_break_glass` in `--json`) and answers **INDETERMINATE (exit 2)** while any
degraded activation is unsettled. If even the owed record cannot be written the
activation is refused: HTTP **503** `BreakGlassUnrecordable` (gRPC `Unavailable`), with
a message naming the offline `keyorix-server admin recover-admin` procedure.

The audit-owed banner (`security.audit_owed`) now reads "N audit records are missing"
instead of "N suspensions", since it counts these rows too.

Schema epoch 5 (additive columns `break_glass_activations.degraded`,
`.audit_settled_at`, `pending_audit_events.break_glass_activation_id`); the
compatibility floor stays 3, so a rolling upgrade or a one-release rollback keeps
working. An older replica never creates degraded activations. If an older replica's
backfill writes the owed rows of a degraded activation (possible only while replicas
of both versions run), the rows land in the chain but the activation is not marked
settled, and verify-audit keeps listing it: confirm and settle it by hand as the
runbook describes ("Settling by hand").

What to do: nothing in the configuration. Alert on the new metric. Operators:
`docs/operator/break-glass-runbook.md`. Monitoring that treats verify-audit exit 2 as
failure will fire while a degraded activation is unsettled, which is intended.
The `503 BreakGlassUnrecordable` answer is in `server/http/handlers/break_glass.go`; the
degraded path is proved by `internal/core/break_glass_degraded_test.go` (SQLite legs run
for this entry; the PostgreSQL leg was not).

## 6p. API and client-visible behaviour changes

None of these needs a configuration change; check clients that depend on them.

- **Audit list paging (#3260).** `GET /api/v1/audit/logs` and `/audit/search` order
  by event time, then id. `total` is exact up to 10,000 matching events and reads
  10,000 with `total_exact: false` above that. An `offset` past the newest 10,000
  events, or one that is not a non-negative integer, answers **400** with a pointer
  to `cursor` (every response carries `next_cursor`; `include_total=true` asks for
  the exact count). Clients that page by `offset` through a large trail must move
  to `cursor`. The first start builds new `audit_events` indexes: on PostgreSQL
  `CREATE INDEX CONCURRENTLY` in the background while the server serves, on SQLite
  during the startup migration with a progress line per index (a large trail
  makes that first start slower).
- **Listener limits (#3312).** REST request headers are capped at 64 KiB (431
  above it; net/http's default was 1 MiB). gRPC: a new connection must finish its
  handshake in `server.grpc.keepalive.handshake_timeout` (default 10s), a connection
  with no RPC in flight closes after `server.grpc.keepalive.max_connection_idle`
  (default 15m), at most 128 concurrent RPCs per connection and 64 KiB of metadata.
  Neither new key can be set to 0 to switch the bound off.
- **Refused secret-value reads (#3175).** A read refused by the secret's own state
  answers a client error with a stable code instead of 500: outside the access
  schedule is 403 `SecretAccessOutsideSchedule`; expired, suspended or
  max-reads-exhausted is 409 `SecretExpired`, `SecretSuspended` or
  `SecretMaxReadsExhausted` (gRPC `PermissionDenied` / `FailedPrecondition`). A
  client that matched on the old 500, or on `Forbidden` for a schedule denial,
  must match the new codes.
- **Database outage (#3326).** A failed credential, account or machine-identity
  lookup is now a retryable 503 (gRPC `Unavailable`), not a 401, and is not
  negative-cached. Clients and load-balancer rules that treated 401 as "stop
  retrying" should retry a 503.
- **Secure cookies behind a TLS-terminating load balancer (#3190, #3181).** Session
  and CSRF cookies get `Secure`, and HSTS is sent, when the request comes from a
  peer listed in `server.http.trusted_proxies` with `X-Forwarded-Proto: https`.
  If your load balancer talks to the server directly, list it there (Helm:
  `server.trustedProxies`). `server.grpc.hsts_preload` is HTTP-only and logs a
  start-up warning. `server.grpc.trusted_proxies` logged the same warning in this
  release and was ignored; a later release reads it for the gRPC client address
  (see the note "Sessions end at the configured ceiling; MFA-required projects
  need a second-factor session", which also covers the session re-login).
- **Files that must be regular (#3178, #3182, #3186, #3187, #3195).** A FIFO or
  other non-regular file at a key, CA, license, metadata, backup, witness or CLI
  input path is refused instead of hanging the start-up.
- **`KEYORIX_DB_PASSWORD` next to a `dsn` (#3159, #3206).** Already in v0.96.1; if
  you upgrade from v0.96.0, a `dsn` that carries a password together with a
  configured `KEYORIX_DB_PASSWORD` / `storage.database.password` refuses to start.

## 6s. PostgreSQL: the server checks it holds the database's DEK (DEK epoch)

On PostgreSQL the database now records which DEK it is encrypted under (the DEK
epoch: `system_metadata` key `dek.epoch`, a fingerprint, not key material). The
first server to start after the upgrade records it, after checking that its DEK
decrypts the newest stored secret version. From then on:

- A server whose DEK is not the recorded one refuses to start (it would write
  rows nobody can decrypt once the old DEK is gone). This catches a replica
  started with an old `dek.key` after a DEK rotation on another host.
- A running server refuses encrypted writes (reads and revocations continue)
  while a DEK rotation is in progress or after one finished elsewhere.
- `admin encryption rotate` fences writes on every replica, waits about 10
  seconds, and locks the encrypted tables against writes during its sweep.

Upgrade every replica before the next DEK rotation: an older binary does not
check the epoch. With several replicas, start one that holds the current key
set first. SQLite is unchanged. See
[`operator/j6-key-rotation.md`](operator/j6-key-rotation.md).

## 6i. Start-up refuses a weak SCIM token and an unneeded KMS context fallback

Two behaviour changes at boot, no new setting. Check before upgrading:

- **SCIM token (`scim.enabled: true`).** Besides the 20-character minimum, the token
  must not be one byte repeated, have fewer than 10 distinct characters, contain a
  placeholder (`changeme`, `password`, `example`, `secret` ...), be made only of sample
  words (`test-token-...`), or equal another configured secret. An upgraded deployment
  gets the ADR-112 grace period: the server starts and logs
  `WARNING: SCIM token is too weak: ... ADR-112 grace period ...` until the first start
  with a token that passes (or with SCIM off); after that, and on a fresh install, it
  refuses to start.
  Replace the token with `openssl rand -base64 32` in Keyorix and in the IdP's SCIM
  connector.
- **`storage.encryption.key_provider.insecure_allow_kms_context_fallback`** (aws-kms,
  gcp-kms). When the stored wrapped KEK already opens with its `kms_encryption_context`
  (the migration it exists for is done), the server refuses to start and says the flag
  can be removed. Remove it before upgrading. A KEK that still needs it starts as before.

Messages and fixes: [startup-refusals.md](operator/startup-refusals.md#weak-scim-token),
[KMS context fallback](operator/startup-refusals.md#kms-context-fallback-no-longer-needed--from-code).

## 6t. `server.grpc.tls.auto_cert: true` now refuses to start

Automatic (ACME) certificates exist only for the HTTP listener. On gRPC the flag
never obtained a certificate: with `server.grpc.tls.enabled: true` the server
started and every gRPC TLS handshake failed, and with `enabled: false` the gRPC
listener served plaintext. A config that sets `server.grpc.tls.auto_cert: true`
is now refused at start-up with a message naming the key (AUTH-2).

If your config has the line, remove it and either give gRPC a certificate:

```yaml
server:
  grpc:
    tls:
      enabled: true
      cert_file: /etc/keyorix/grpc.crt
      key_file: /etc/keyorix/grpc.key
```

or terminate gRPC TLS at a proxy. `server.http.tls.auto_cert` is unchanged.

Not run against a release build. Proved on main by
`internal/config/config_extra_test.go:TestValidate_GRPCAutoCertRefused` (both `enabled`
values), `internal/config/config_load_test.go:TestValidate_RejectsGRPCAutoCert` and
`server/grpc/server_s23_test.go:TestNewServer_RefusesAutoCert`, all run for this entry.

## 6u. Failure audit events are now stored with `success = false`

`mfa.failed`, `mfa.error`, `webauthn.failed` and the other audit events whose name
records a failure (`auth.session_revocation_failed`, `auth.keep_session_lookup_failed`,
`auth.session_revocation_panicked`, `secret.rotate_failed`, `dynamic_lease.revoke_failed`,
`notification.failed`, `system.audit_verification_state_rejected`, and the rest of the
`internal/core` events whose name ends in `.failed`, `_failed`, `.error`, `_rejected` or
`_panicked`) were written with `success = true`, so a wrong TOTP code or a failed
passkey assertion was invisible to `success = false` filters, SIEM rules and exports
(#3363). New rows have `success = false`; the family guard also holds every
`internal/core` event ending in `denied`, `refused` or `unresolved` to `success = false`
(#3363 changed none of those). **Rows written before the upgrade keep
`success = true`**: audit rows are hash-chained and never rewritten. A query or SIEM
rule that must cover older history should match on `event_type` as well as
`success`. `access_request.rejected` is unchanged (it records a successful decision).
Proved on main by `internal/core/audit_failure_events_success_false_test.go`
(`TestMFAFailed_IsStoredWithSuccessFalse` and its siblings) and the family guard
`audit_failure_events_success_false_guard_test.go:TestFailureNamedAuditEvents_AreWrittenWithSuccessFalse`,
run for this entry (not against a release build).

## 6v. SCIM no longer creates or manages `sso:` accounts (#3493)

`external_id` values starting with `sso:` are reserved for the binding SSO sign-in
writes (`sso:<provider>:<sub>`). After the upgrade:

- `POST /scim/v2/Users` with an `externalId` that starts with `sso:` is refused
  (`ProvisionSCIMUser`, `TestProvisionSCIMUser_RejectsReservedSSOExternalID`).
- Accounts whose `external_id` starts with `sso:` are not SCIM-managed: SCIM get,
  list, update, deactivate, delete and group membership refuse them
  (`TestSCIMEntryPoints_SSOClaimedAccountIsNotSCIMManaged`). This includes accounts
  created just-in-time by SSO, and native accounts that signed in through SSO.

**Check after upgrading.** If your IdP's SCIM connector ever sent an `externalId`
starting with `sso:`, SCIM created a row that SCIM can no longer deactivate or delete.
Before this change the server accepted such an `externalId` on create. A plain
`external_id LIKE 'sso:%'` query also lists every account SSO itself claimed or
created, so join to the audit rows SCIM wrote when it created the account. The audit
event's `user_id` is the acting principal, not the new user; the new user's id is in the
description (`SCIM provisioned user <id> (username=..., externalId="...", active=...)`).
This one statement runs unchanged on SQLite (`sqlite3 <database file>`) and PostgreSQL
(`psql`):

<!-- upgrading-6v-check-query -->
```sql
SELECT u.id, u.username, u.email, u.external_id, u.account_state
FROM users u
JOIN audit_events a
  ON a.event_type = 'scim.user_provisioned'
 AND a.description LIKE 'SCIM provisioned user ' || CAST(u.id AS TEXT) || ' (%'
WHERE substr(u.external_id, 1, 4) = 'sso:'
  AND u.deleted_at IS NULL
ORDER BY u.id;
```

Every row returned was created by SCIM and carries an `sso:` id, so it is no longer
SCIM-managed. No rows means nothing to do. The check only sees accounts whose
`scim.user_provisioned` audit row is still in the audit log (audit retention purges old
rows). A bare `external_id LIKE 'sso:%'` with no join answers a different question: which
accounts SSO owns.

Decide per row whether the person should still have access, and if not, offboard the
account in Keyorix. An IdP-side disable of an SSO/JIT account does not revoke its
sessions or PATs; see SCIM-7 in
[security/threat-models/scim-and-sso-accounts.md](security/threat-models/scim-and-sso-accounts.md)
and [Offboarding an SSO / JIT account](CONFIGURATION.md#offboarding-an-sso--jit-account).
Deactivate such accounts, or revoke their PATs, in Keyorix.

## 6x. CLI: webhook URLs and tokens stay off the command line

Changes in the `keyorix` CLI and web UI; the server needs no action. Check your scripts
before upgrading the CLI:

- **`keyorix notification channel add|update --url <webhook>` is now refused** (exit
  code 2, the value is never echoed). A webhook URL is a credential: the token lives in its
  path. Give it with `--url-file <relative path>` or `--url-file -` (stdin), for example
  `printf %s "$SLACK_URL" | keyorix notification channel add ops-slack --type slack
  --url-file -`. While you migrate, `KEYORIX_ALLOW_INSECURE_SECRET_FLAGS=1` turns the
  refusal back into a warning. `channel get` shows the masked `https://host/…` that the
  server returns since the v2 channel contract; the full URL is not retrievable after
  create. The web form takes the URL in a password-type field and, for an existing
  channel, shows the masked value with a "Replace URL" button.
- **Every refused secret flag and a bad `keyorix doctor --output` now exit with code 2**
  (usage error) instead of 1. A script that branched on 1 for "login --password was
  refused" must accept 2. `keyorix doctor` itself still exits 1 when a check failed; this is
  now in the exit-code table of `keyorix --help`.
- **New:** `KEYORIX_TOKEN_FILE=<path>` (mode 0600/0400, or 0440 as a mounted Secret; setting
  `KEYORIX_TOKEN` too is an error), and `keyorix machine token issue --output-file <path>`
  (new 0600 file, refuses to overwrite). A bad token file is an error naming the file, never
  a silent fallback to the stored login.
- **Operator messages name real commands.** The nonce-budget warning, the KMS context
  fallback warning, the Shamir commitment warning and the `require_existing_path` refusal now
  say `keyorix-server admin encryption rotate --confirm`, `keyorix-server admin encryption
  migrate-provider ...`, `keyorix-server admin encryption shamir-split` and `keyorix-server
  admin init`, which exist; the old texts named commands that do not. If you alert on the
  old wording of these log lines, update the pattern.
- **Dynamic-secret targets on a private network:** `POST /api/v1/dynamic-secrets/configs`
  (and issue) now answer 400 with `the admin_dsn host "..." is a private or link-local
  address, which the server's egress policy refuses ... set
  dynamic_secrets.insecure_allow_private_network_dynamic_secret_targets: true` instead of
  "an internal error occurred". Behaviour is unchanged: the target is still refused unless a
  server operator sets that option.

## 6y. SECURITY: audit Vault access migrated with keyorix-migrate v0.96.0–v0.96.3

If you ran `keyorix-migrate vault apply-access` with v0.96.0, v0.96.1, v0.96.2 or v0.96.3,
some migrated machine identities may hold grants wider than their Vault policy: a policy
path narrower than the project/environment it was mapped to (one secret, a sub-folder, part
of a `--path-map` prefix) was granted on the whole environment, and `list` was mapped to
`secrets.read` in every stanza: `list`-only and KV v2 `metadata/` stanzas, and also write
stanzas that list (`["create", "update", "list"]`, `["delete", "list"]`), whose identity
could then read every secret value in its environment (`list-as-read`). Upgrading `keyorix-migrate` does not change
grants that already exist. With the new `keyorix-migrate`, run (read-only, same flags as the
original `apply-access`; the Keyorix token must see every project, i.e. hold `secrets.read`
at the global scope and not be a project-restricted PAT):

```sh
keyorix-migrate vault audit-access --vault-addr https://vault.example.com:8200 \
  --server https://keyorix.example.com --token-file ./pat.txt \
  --k8s-issuer https://k8s.example.com --path-map <the same --path-map values>
```

It lists each grant that is wider than its Vault policy, why, and the API call that revokes
exactly that grant. A finding marked `POSSIBLY WIDER THAN VAULT` (`"status": "unconfirmed"`
in `--json`) is one where the current rules also grant that role in the same project at
another environment, so the API cannot tell the two apart; revoking a grant that does not
exist is a harmless 404. It exits 1 when it finds any, and also when the audit is incomplete
because a Vault input (`sys/mounts`, the policy list, a policy, an auth role or user list, a role or user)
could not be read, or because the Keyorix token cannot see every project (the project list
holds only the projects a token may read, so grants into the others would be missed): grant the
Vault token the `healthscan-policy.hcl` stanzas, use a Keyorix token with global `secrets.read`,
and re-run until it exits 0. `--json` prints `{"complete", "warnings", "findings"}`. Kubernetes roles are audited
only with `--k8s-issuer` (it warns when they exist and the flag is missing). Revoke the
findings, then re-run `plan-access`: the narrow stanzas are now reported for review instead
of widened.

Two more shapes, both in every release that shipped `plan-access`:

- **Cross-mount scopes** (`cross-mount-scope`): under the default convention a policy on one KV
  mount (`secret/data/team-a/prod/*`) was granted on `team-a/prod` even when another KV mount
  also holds `team-a/prod/` paths that land there. `audit-access` now lists every KV mount
  (names only) and reports such grants. It sees today's Vault tree: a mount emptied since the
  migration is not reported, and a mount it cannot list counts as holding paths (reported).
  A `plan-access` file written before this release is refused by `apply-access`: re-run
  `plan-access`. The same holds for a `--path-map` scope (the flag takes numeric IDs,
  `<vault-prefix>=<project-id>:<environment-id>`): `--path-map secret/data=<id of team-a>:<id of dev>`
  maps the secret mount into team-a/dev, and `kv1/team-a/dev/x` lands in team-a/dev by name, so
  a grant there reaches it too. `plan-access` and `audit-access` now report such a policy as
  `cross-mount-scope` and print the other mount's path; send that mount's paths to their own
  scope with another `--path-map` entry to clear it. The policy's own mount counts too: with
  `--path-map secret/data/legacy=<id of team-a>:<id of dev>`, `secret/team-a/dev/x` lies outside
  `secret/data/legacy/*` and lands in team-a/dev by name, so the report prints
  `secret/team-a/dev/: present (policy mount, outside the policy)`.
- **`secrets.read` implies listing** (known residual, not revocable by an upgrade): a migrated
  `secrets.read` grant also lists secret names and reads version metadata in its scope, which
  a Vault policy with `read` on `data/` but no `list`/`read` on `metadata/` did not allow.
  Never values. `plan-access` now names every such policy ("Access added beyond Vault" in the
  report, `implied_access` in the JSON); if names must stay hidden for one of them, revoke its
  grant and grant the secrets by hand.

## 6z. Roles carry an assignable scope (added in schema epoch 7, #3546)

The first boot adds `roles.assignable_scope` (the column arrived with schema epoch 7, which
left the compatibility floor at 3, so an epoch-6 replica keeps running during a rolling
upgrade) and sets it once:
`project_*` roles `project`, `system_*` and `alert_operator` `global`, the legacy
`admin`/`editor`/`viewer`/`auditor`/`super_admin` roles and **every existing custom role
`any`** (nothing that worked before breaks). Roles created after the upgrade default to
`project`.

The legacy roles no longer stay `any` (#3605): they are install-wide only and a new grant of
one on a project is refused, while grants already held on a project keep working. See the
upgrade note "The legacy roles can no longer be granted on a project".

What to check:

- **API clients that create roles and then grant them without `project_id`** now get 400:
  send `"assignable_scope": "any"` (or `"global"`) on `POST /api/v1/roles`, or change the
  role with `PUT /api/v1/roles/{id}`.
- **A `system_*` role granted with a `project_id`** (for example through project members or a
  project invitation) is now refused; grant it without a project.
- **The startup `WARNING` lists** existing grants outside their role's scope, pending
  invitations that can no longer be accepted, SSO settings that would create such grants,
  and grants at `project_id=0` with an `environment_id`. Nothing is changed or removed
  automatically, and the check never blocks startup.
- **Mixed versions and rolling back the binary.** A binary from before epoch 7 (epoch 6, or
  older down to the compatibility floor, 3) ignores `assignable_scope`: an epoch-6 one
  refuses only the four `project_*` built-ins without a project. While it runs, a custom role set to `project` or `global`, or a
  `system_*` role offered on a project, is not refused by that binary. Roles it creates get
  the column default, `project`. Finish the rollout (or the rollback) promptly and read the
  startup `WARNING` on the new version afterwards.

## 6za. The key-set manifest: first start adopts your key files (#2900)

The server now keeps `keyset.manifest.json` next to the DEK: a SHA-256 and a
generation number for every key file (salt, wrapped DEK, KMS/TPM blob, Shamir
shares). Every key operation updates it (first boot, `rotate`, `rotate-kek`,
`migrate-provider`, `restore`), and every start compares the files with it, so a
key directory assembled from two backups is refused at boot, whatever the files'
modification times, instead of failing at the first decrypt.

- **First start after the upgrade.** An existing install has no manifest. The
  server records the current files once, logs `[WARN] key set: no key-set
  manifest (an install that predates it): adopted the current key files ...`,
  writes an `encryption.keyset_manifest_adopted` audit event, and starts. Nothing
  to do. An incomplete set (some key files missing) is still refused, as before.
- **An interrupted `rotate-kek` is finished at start-up.** If `rotate-kek` stopped
  after it replaced the DEK but before the salt, the server completes the rename
  from `kek.salt.pending`, logs a WARN, writes an
  `encryption.keyset_rotation_finished` audit event, and from then on the master
  passphrase is the **new** one you gave `rotate-kek`. A rotation that stopped
  before it changed anything only logs that its staging files can be deleted.
- **Never rotate keys with an N-1 admin binary.** An older `keyorix-server admin`
  (a rollback, an old admin image, a second host not yet upgraded) neither
  updates this manifest nor checks the DEK epoch (section 6s). A key it rewrites
  makes the next start of this version refuse the file as "does not match the
  key-set manifest", and on PostgreSQL leaves the epoch naming the old DEK so
  replicas with the new keys refuse to start. Upgrade every host and admin image
  before the next `rotate`, `rotate-kek`, `migrate-provider` or `restore`. If it
  already happened and you know the files belong together, stop the server,
  remove `keyset.manifest.json` (the next start adopts the current files, with
  the WARN and audit event above), and see section 6s for the epoch.
- **Moving or hand-copying key files.** Copy the whole key directory, manifest
  included. Restoring a single file from another backup is refused at start-up;
  use `keyorix-server admin restore`, which installs the whole set and records a
  new manifest.

The manifest's hashes are not keyed: they catch a mixed or half-restored set, not
someone who can already write the key directory. See
[`operator/startup-refusals.md`](operator/startup-refusals.md) ("Key file set
incomplete or mixed", "Key operation interrupted mid-commit").

## 6zb. `admin backup` refusals after a key rotation (#4104, #4105)

- On PostgreSQL, `keyorix-server admin backup` now refuses (non-zero exit, no archive) when its
  key directory's DEK is not the one the database's `dek.epoch` names. With several key directories
  (`storage.encryption.key_dir_lock: database`) that is every replica that has not received the new
  key set after a DEK rotation: distribute it (`docs/multi-replica-keys.md`) before backing up from
  that replica. Scripts that back up from an arbitrary replica right after a rotation should expect
  this refusal until the rotation is finished and distributed.
- `admin validate --posture` now reports a `[backup]` deviation while a key-rotation staging file
  (`<dek_path>.pending`, `<salt_path>.pending`) makes `admin backup` refuse, so its exit code is
  non-zero in that state.

## 6zc. `audit verify` right after a v0.96.x upgrade

Plain `keyorix audit verify` (and `GET /api/v1/audit/verify`) reports `VALID` only when a full
re-walk of the audit chain has completed recently. v0.96.x kept no record of one, so the first
answer after the upgrade is `NOT PROVEN` with `no full verification has completed yet` (exit code
1). That is the fail-closed answer, not damage to the chain: a break reads `BROKEN` and names the
first bad event.

What changed (#3743): before, the new server waited behind the checkpoint v0.96.x had just
written and ran its first re-walk up to 24 hours after the start, so `audit verify` said
`NOT PROVEN` all that time. Now the server runs the first re-walk at once when no full verification
is on record. The start log says `Audit-checkpoint scheduler enabled ... first tick in 0s`.

- A chain of up to 100,000 audit events is re-walked in that first tick: plain `audit verify`
  reads `VALID` within seconds of the start.
- A longer chain is re-walked in 7 segments, one per daily tick, so plain `audit verify` stays
  `NOT PROVEN` for up to a week. To prove it now, run `keyorix audit verify --full` once. It runs
  the whole walk as a background job on the server and prints `Audit chain: VALID`, and later plain
  calls are `VALID` too.

A post-upgrade check script should call `keyorix audit verify --full`: it gives the same answer
for every chain length.

## 6zd. Boot failures now exit 78 or 75, and the shipped systemd unit stops restarting on 78

`keyorix-server` used to exit 1 for every start-up failure, so under `Restart=always` a missing
passphrase file, a refused config or an unreachable KMS all became a restart every five seconds.
It now exits with a status that says which kind of failure it was, and prints one hint line last
on stderr (`keyorix-server: exit 78 ...` / `exit 75 ...`; no secret, no path):

| Exit status | Meaning | Shipped `deploy/edge/keyorix-server.service` |
|---|---|---|
| 78 | Refused configuration or missing/unusable key material: an operator must fix it. | `RestartPreventExitStatus=78`: not restarted; fix, then `systemctl restart keyorix-server`. |
| 75 | A dependency that may come back (cloud KMS, its sign-in endpoint or remote database unreachable, a KMS answering 5xx or throttling, or a key-provider fallback chain with a member that could not be reached). | Retried every `RestartSec`. |
| 1 | Everything else, as before. | Retried every `RestartSec`. |

**What to do when upgrading:**

- If you installed `keyorix-server.service` from `deploy/edge/`, copy the new file over yours
  (or add `RestartPreventExitStatus=78` and set `RestartSec=30`), then `systemctl daemon-reload`.
  The unit's `RestartSec` rose from 5 to 30: it is one delay for every restart, so after a crash
  the server is back after 30 s, not 5. systemd's growing delay (`RestartSteps=`) needs v254 and no
  minimum systemd version is documented, so the delay is fixed.
- A supervisor of your own (a `restart: always` container policy, a wrapper script, monitoring)
  that treats any non-zero exit as "retry" keeps working. One that alerts on exit status 1
  specifically should also match 78 and 75. No config key changed.
- Checked natively against the built binary (missing passphrase file, missing key file, unparseable
  config, `aws-kms` access denied: 78; unreachable `aws-kms` endpoint, `aws-kms` answering 500 or
  throttling, Postgres not listening: 75; malformed Postgres DSN: 78). A real systemd and a container start are pending
  e2e VM. See `docs/edge-deployment.md` §7a, "Start after a reboot".

## 6ze. BREAKING: a `*` in a CORS origin refuses to start (#4382)

`server.http.allowed_origins` entries such as `https://*` or `https://*.example.com`
were accepted and treated by the CORS layer as patterns, giving every matching
origin a credentialed response. The same applied to `server.http.domain` when
`allowed_origins` is empty (the default origin is `https://<domain>`). Both now
refuse to start, naming the setting. Before upgrading, check your config:

```sh
grep -nE 'allowed_origins|domain:' /etc/keyorix/keyorix.yaml
```

and replace any pattern with the exact origins your web UI is served from, e.g.
`allowed_origins: ["https://keyorix.example.com"]`.

## 6zf. Dynamic-secret configs whose `admin_dsn` names a server file

A dynamic-secret config stored before #3952 can carry an `admin_dsn` option that
makes the driver read a file on the Keyorix server: PostgreSQL `sslrootcert`,
`sslcert`, `sslkey`, `passfile`, `service`, `servicefile`; MySQL `allowAllFiles`;
MongoDB `tlsCAFile` and the other `tls*File` / `ssl*File` options, or an
`authMechanism` of `MONGODB-AWS`, `MONGODB-OIDC` or `GSSAPI`.

- **Issue and renew from such a config fail** with an error naming the option.
- **Revoke and the expiry sweep still drop its leases (#3980)**: the option is
  removed and the named file is never read. A CA file is replaced by the system
  trust store, so a target signed by a private CA fails the TLS handshake and
  the lease stays `revoke_failed` with the option named in the error. PostgreSQL
  `service`/`servicefile` and the MongoDB mechanisms above cannot be removed, so
  their leases stay `revoke_failed`.

After the upgrade, look for `WARNING: dynamic secrets:` in the server log at
startup: it counts these configs and their live leases and lists each config. List
them with `keyorix dynamic-secret refused-dsn --project-id <id>` and replace the
stored `admin_dsn` of each with `keyorix dynamic-secret set-admin-dsn <config-id>`
(the DSN is read from `KEYORIX_DYNAMIC_ADMIN_DSN` or stdin, never the command line).
Drop by hand the database user of every lease that stays
`revoke_failed`, especially on MongoDB and MySQL, whose users never expire on
their own. The full table is in
[CONFIGURATION.md](CONFIGURATION.md#revoking-leases-of-a-config-whose-admin_dsn-names-a-server-file).

## 6zg. Config keys that are ignored today and will be rejected after the next minor release

On every start the server prints `WARNING: deprecated config key: "<key>" is deprecated and
ignored ... it will be rejected after the next minor release` for each key below that is present
in `keyorix.yaml`. No Keyorix feature reads them, so nothing changes while they stay; remove them
now so the config still loads at the next minor release. None has a replacement: the setting
never took effect.

| Key | Written by | What to do |
|---|---|---|
| `secrets.chunking` (the whole block) | `admin init` up to v0.96.x | delete the `chunking:` line and its indented sub-keys |
| `secrets.limits.max_secrets_per_user` | `admin init` up to v0.96.x | delete that one line; keep the other `limits:` keys such as `max_secret_size` |
| `server.http.keepalive` (the whole block) | hand-written configs only | delete it; only `server.grpc.keepalive` is read |

A config written by the current `admin init` contains none of them. A v0.96.x config contains the
first two. To check a file: `grep -n -E 'chunking|max_secrets_per_user|keepalive' keyorix.yaml`.
Take a copy first (`cp keyorix.yaml keyorix.yaml.bak`), edit with the server stopped, and confirm
the warnings are gone from the next start's log.

Renamed keys (old name still accepted, with a warning, and rewritten in memory) are a different
case; they are listed in the renamed-settings table in `docs/CONFIGURATION.md`.

Also on the first start after a v0.96.x upgrade: `keyorix audit verify` reports `NOT PROVEN`
until the first full re-walk of the chain completes; see `audit-verify-after-v096-upgrade.md`.

## 6zh. The legacy roles can no longer be granted on a project (#3605)

`admin`, `editor`, `viewer`, `auditor` and `super_admin` are now install-wide only (`assignable_scope`
`global`), so the ADR-021 two-tier model is the only one: `system_*` and these roles without a project,
`project_*` roles on a project. This replaces what §6z says about the legacy roles staying `any`.

**What stops being accepted.** A new grant of one of these roles with a project, for users, groups,
machine identities and invitations, on every API, gRPC and CLI path. The refusal is a 400 (gRPC
`InvalidArgument`) that names the role to use:

```
role viewer is install-wide and can no longer be granted on a project; grant project_viewer on the project instead
```

Re-running an automated grant (for example `keyorix machine grant-role ci --project default --role viewer`)
counts as a new grant and is refused even if the machine already holds it. Update such scripts.
Grants of these roles without a project are still accepted. Machine identities always hold their
grants on a project, so they can no longer be given a legacy role at all: use the project role.

| Legacy role at a project | Grant instead | Difference |
|---|---|---|
| `viewer` | `project_viewer` | `project_viewer` has no `audit.read`; use `project_auditor` to keep it |
| `editor` | `project_developer` | same permissions |
| `admin`, `super_admin` | `project_admin` | both bypass permission checks at their project; `project_admin` cannot manage the install |
| `auditor` | `project_auditor` | compare with your own `auditor` role, which is not seeded on new installs |

**Check two settings and requests.** Break-glass grants at a project, so a legacy
`break_glass.emergency_role` (`editor`, `viewer`, `auditor`) now refuses every activation: set it to a
contained project role such as `project_developer` before you need it. It is logged at startup and is a
deviation in the posture report. A pending access request that suggests a legacy role is refused
when approved; a single approver can grant a project role instead, and a request under M-of-N approval,
whose role is fixed, must be made again.

**What does not change.** Grants already held on a project are not removed, narrowed or converted,
and they keep authorizing exactly as before. Removing them, and setting a role set that keeps them, still
work. The first start of this version (or the first `keyorix-server admin` command, which migrates
too) sets the five roles to `global`, whichever older version you come from; it changes no grant,
adds no schema and leaves the schema epoch and its floor alone. That start logs one line, `storage: tightened
assignable_scope of N legacy role row(s) from any to global`, and only when it changed a row.

**How to find what to replace.** With the server stopped, as for every posture check:

```
keyorix-server admin validate --posture
```

The `WARN` section lists every existing per-project grant of a legacy role (user, group or machine
identity, role, project), the exact commands to replace it, pending access requests that suggest a legacy
role (request id, requester, project and the project role to approve it as) and pending invitations that
can no longer be accepted. A name that holds a newline or another control character is shown quoted, and
gets no copy-and-paste command. It does not count toward the exit code. A check that could not read the database reports
a deviation instead of an empty list. The same list appears as a `WARNING` at every server start
(the first 50 grants). Grant the project role first and remove the legacy grant second, so access is
never interrupted. A time-bound grant needs `--ttl` on the replacement to stay time-bound.

**Rolling back the binary.** The roles stay `global`, and an older binary reads the same column, so
it refuses these grants too, without naming the replacement.

## 6zi. MongoDB dynamic-secret configs whose `admin_dsn` has `tlsInsecure=true`

A MongoDB dynamic-secret config can carry `tlsInsecure=true` (or its alias
`sslInsecure=true`, in any option-name case) in its `admin_dsn`, for example
`mongodb://admin:password@mongo.internal:27017/?tls=true&tlsInsecure=true`. The driver
then connects over TLS without checking the server certificate or host name. From this
release (#4374):

- **Issue from such a config fails** with an error naming `tlsInsecure`, unless
  `dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport` is enabled. With
  that setting on, the connection is made and the server logs
  `WARNING: mongodb admin_dsn host "<host>" has tlsInsecure=true`.
- **Saving such a DSN is not refused yet**: the check runs when a credential is issued
  or revoked, not when the config is created or updated.
- **Revoke and the expiry sweep still drop the users**: with that setting off,
  `tlsInsecure` is removed and the certificate is verified. A target whose certificate
  is not trusted by the Keyorix server fails the handshake, and the lease stays
  `revoke_failed` with an error that names `tlsInsecure`. MongoDB users have no native
  expiry, so such a user stays able to log in until it is dropped.
- **A `mongodb+srv://` `admin_dsn` that turns TLS off** with `TLS=false` or `SSL=false`
  (any case other than lower case) is now refused like `tls=false`, unless the same
  setting is enabled.

What to do, before or after upgrading:

- Before upgrading, you can revoke the leases issued from such configs while the old
  release still connects to the target.
- Give the MongoDB server a certificate the Keyorix server's system trust store accepts
  (an `admin_dsn` cannot name a CA file: `tlsCAFile` is refused on issue and removed on
  revoke), then replace the stored `admin_dsn`
  without `tlsInsecure` using `keyorix dynamic-secret set-admin-dsn <config-id>` (the
  DSN is read from `KEYORIX_DYNAMIC_ADMIN_DSN` or stdin, never the command line).
- Drop by hand (`db.dropUser("<username>")` in the `admin` database) the MongoDB user of
  every lease that stays `revoke_failed`.

## 6zj. MySQL admin DSNs with `compress=true`

The MySQL clients Keyorix builds for operator-supplied endpoints (dynamic MySQL credentials and
MySQL password rotation) now dial through a guard that bounds what a server can make the driver
allocate (#4567). The guard follows the plaintext packet framing and does not support the
compressed protocol, so from this release:

- **A MySQL `admin_dsn` or rotation DSN with `compress=true` fails to connect.** Issue, revoke
  and rotation against such a target fail with `invalid connection`; the server log carries the
  driver's `[mysql]` line `netutil: MySQL packet rejected: compressed protocol is not supported
  on a guarded connection`.
- **Saving such a DSN is not refused**: the failure appears at the first connection.

What to do: remove `compress=true` from the DSN (for a dynamic-secret config, replace the stored
`admin_dsn` with `keyorix dynamic-secret set-admin-dsn <config-id>`, which reads the DSN from
`KEYORIX_DYNAMIC_ADMIN_DSN` or stdin). Connections that use TLS (`tls=true` and the other `tls=`
modes) are not affected by this change.

## 6zk. Project names are unique ignoring case and Unicode normalization on both backends

The unique index on live project names (`uniq_projects_name_active`) used SQL `LOWER(name)`.
SQLite's `LOWER` folds ASCII only and PostgreSQL's follows the database locale, so the two
backends accepted different sets of names. Projects now carry a `name_folded` column (NFC plus
case folding, computed in Go like `username_folded`); the same index name is rebuilt on it and
`GetProjectByName` looks up by it. This is schema epoch 10.

**What you will see on upgrade.** The column is added and backfilled for live projects, then the
old index is dropped and rebuilt. If two live projects fold to the same name, the server refuses
to start and changes nothing: no row is renamed, backfilled or deleted, and the old index stays.
The error ends with:

```
(project names must be unique ignoring case and Unicode normalization. The server cannot start to
rename them itself: with the server stopped, rename one project of each listed group directly,
e.g. UPDATE projects SET name = '<new name>' WHERE id = <id>, then start it again; nothing was
changed by this check)
```

and names the folded value and the project ids of each colliding group.

**What to do.** With the server stopped, rename one project of each listed group, for example:

```sql
UPDATE projects SET name = '<new name>' WHERE id = <id>;
```

then start the server again. Soft-deleted projects are not checked.

Project names created through the API, CLI or gRPC were already limited to letters, digits,
spaces, `-` and `_`, so existing installs are unlikely to be affected. A pair can exist only if
it was created before the ASCII-only name check applied to every writer.

**Mixed versions.** Do not run a pre-release build with a schema epoch from 3 to 9 together with
this build against the same database: such a build writes projects without `name_folded`. No
released version is affected (v0.96.3 is at epoch 2 or lower, and the epoch floor refuses it).

## 6zl. Redis dynamic-secret configs whose `admin_dsn` has `skip_verify=true`

A Redis dynamic-secret config can carry `skip_verify=true` (or `skip_verify=1`) in its
`admin_dsn`, for example `rediss://:password@redis.internal:6380/0?skip_verify=true`.
go-redis then connects over TLS without checking the server certificate. From this
release (#4377):

- **Issue from such a config fails** with an error naming `skip_verify`, unless
  `dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport` is enabled. With
  that setting on, the connection is made and the server logs
  `WARNING: redis admin_dsn "<host:port>" has skip_verify=true`.
- **Saving such a DSN is not refused yet**: the check runs when a credential is issued,
  not when the config is created or updated.
- **Revoke and the expiry sweep still drop the leases**: with that setting off,
  `skip_verify` is removed and the certificate is verified. A target whose certificate is not trusted by the Keyorix
  server fails the handshake, and the lease stays `revoke_failed` with an error that
  names `skip_verify`.

What to do: give the Redis server a certificate the Keyorix server trusts, then replace
the stored `admin_dsn` without `skip_verify` using
`keyorix dynamic-secret set-admin-dsn <config-id>` (the DSN is read from
`KEYORIX_DYNAMIC_ADMIN_DSN` or stdin, never the command line). Delete by hand the ACL
user of every lease that stays `revoke_failed`: Redis ACL users never expire on their own.

## 6zm. Relative key paths must be used from the config file's directory (#4249)

- A relative `storage.encryption.dek_path`, `salt_path` or key-provider path
  (`wrapped_key_path`, `shamir_share_files`, `file_path`) is now defined against the config
  file's directory, the base a relative `storage.database.path` already used. Key files are
  still opened from the working directory, so the server, and `admin encryption` commands,
  started from any other directory now refuse to start with
  `storage.encryption.dek_path "keys/dek.key" is relative, and relative key paths are resolved
  against the config file's directory (...)`, naming the key and the fix. Before, such a start
  used (or generated) another key set under the working directory and took another DEK lock,
  so a second server on the same database was not excluded.
- Nothing changes for an install started from its config directory
  (`KEYORIX_CONFIG_PATH=./keyorix.yaml`, the layout `admin init` writes) or one using absolute
  key paths (the container and Helm configs). The configured values are not rewritten, so
  existing backup archives restore as before.
- If a service manager starts Keyorix with `KEYORIX_CONFIG_PATH=/abs/keyorix.yaml` from
  another working directory, either set the key paths to absolute paths of the files the
  install has been using, or set the working directory to the config file's directory.

## 6zn. Setting a member's roles needs authority over every requested role

`PUT /api/v1/projects/{id}/members/{userId}` and `PUT /api/v1/users/{id}/roles` now check the
granter ceiling on every requested role, not only on roles the request adds.

Before: a `roles.assign` holder who could not grant role X got 200 when the target already held X,
either because nothing changed or because the request only removed the target's other roles.

Now: the same request answers 403 and changes nothing. The caller must hold every permission each
requested role bundles. Roles the request removes are not judged, so removing a role the caller
could not grant still works when every role that stays is within the caller's authority.

What to do: an integration that sends a member's full role set through either route with a
credential that cannot grant one of those roles must use a credential that can, or stop sending
the request. `POST /api/v1/projects/{id}/memberships` also now answers 403 instead of 500 for a
role the caller may not grant.

## 6zo. A Shamir share file that fails the owner and mode rule now stops the server

**Who is affected:** deployments with `storage.encryption.key_provider.type: shamir`, or a
`shamir` entry in `fallbacks`, that read shares from `shamir_share_files`. Shares from
`shamir_share_env` and its `_FILE` form were already refused.

**Old behaviour:** a too-open or foreign-owned share file was refused only by the startup
permission check. With `security.enable_file_permission_check` off, with
`security.allow_unsafe_file_permissions` on, or during the ADR-112 upgrade grace it was a warning
and the server unsealed anyway.

**New behaviour:** the file is refused whenever it is read, in every one of those modes, and in the
admin commands that unseal (`rotate-kek`, `migrate-provider`, restore). None of those settings
changes this. A loose share file that only warned before now stops the server from booting, and
the error names the file:

```text
shamir key provider: read share /etc/keyorix/share-1.hex: mode 0644 is too open (accessible to other users) -- refusing to trust it; ...
```

If a `fallbacks` provider is configured, the server logs that error and tries the next provider
instead of stopping, so a refused share can move the server onto a weaker provider. Check the
boot log for `key provider: shamir failed`.

The rule is the one every key-material secret follows. The file must be owned by the server's user
or by root, with mode `0600` or `0400`. The one exception is an orchestrator mount (Kubernetes
`fsGroup`, Docker `group_add`): owned by root, in a group the server belongs to, mode `0440`.

**What to do, before upgrading:** on each host, for every path in `shamir_share_files`:

```bash
stat -c '%a %U:%G %n' /etc/keyorix/share-*.hex
chmod 0600 /etc/keyorix/share-1.hex
chown keyorix /etc/keyorix/share-1.hex   # the user the server runs as
```

Do this with `chmod` and `chown`. `keyorix-server admin encryption fix-perms` unseals the KEK before
it touches any file, so after the upgrade it stops at the same refusal.

## 6zp. SQLite accepts `audit_durability: standard` (read audits only)

**Nothing changes unless you set it.** SQLite installs stay on `strict`, the
SQLite default, and open no extra connection.

Before: `storage.database.audit_durability: standard` (or the deprecated
`insecure_audit_skip_durable_sync: true`) on a SQLite backend refused to start
with `standard is only supported with PostgreSQL`.

Now (ADR-112 Amendment 7) a SQLite server set to `standard` starts and opens
one extra connection to the same database file with `synchronous=NORMAL`. The
audit flusher commits a batch on it only when every row is a successful
secret-value read audit (`secret.read`, `connect.secret_read`). Secret writes,
revocations, rotations, the audit rows of every mutation, denied reads and
mixed batches stay on the `synchronous=FULL` pool. The start-up log says so:

```
INFO: audit durability: standard (committed before every disclosure; secret mutations and their audit rows are synced to disk, successful read audits are not: ...)
storage: audit_durability standard: successful secret-read audits commit on a dedicated synchronous=NORMAL connection; every other transaction stays synchronous=FULL (ADR-112 Amendment 7)
```

What it costs: a server process crash still loses nothing. An OS crash or
power loss can lose the read-audit rows (and their access-log rows) committed
since the last disk sync, as a tail; never a gap or fork in the audit chain and
never a committed mutation. SQLite has no background WAL writer, so no timer
bounds that window; the next write or checkpoint ends it. On an in-memory
database the setting has no effect.

To stay as you are, do nothing, or write `audit_durability: strict`. The level
is recorded by the start-to-start settings diff like any other change.

## 6zq. Outbound webhooks to 100.64.0.0/10 (CGNAT) are now refused

**Who is affected:** deployments that send a notification channel, a notification webhook or chat
message, an audit SIEM forward or an evidence webhook to an address in RFC 6598 shared address
space, 100.64.0.0/10. A common case is a receiver reached over a Tailscale or carrier-grade NAT
address (100.x.y.z).

**Old behaviour:** these guards used Go's `ip.IsPrivate()`, which does not include 100.64.0.0/10,
so such a receiver was reachable. So was Alibaba Cloud's instance-metadata endpoint,
100.100.100.200, which is why this changed.

**New behaviour:** the address is refused like any RFC 1918 address, directly and in every
IPv6 form that embeds it (`::ffff:100.64.0.1`, `64:ff9b::6440:1`, ...). The check runs when the
URL is saved and again on every dial, so an existing receiver on 100.64.0.0/10 starts failing at
send time after the upgrade. The error says the target resolves to a private/link-local address.

**What to do, before upgrading:** look for receivers on 100.64.0.0/10 in your channel URLs and in
the `audit.siem`, `evidence_delivery.webhook` and `notifications.webhook` endpoints.

- Move the receiver to a public address or a hostname that resolves to one, where you can.
- For an audit SIEM, evidence webhook or notification webhook that must stay on the internal
  network, set its existing opt-out: `audit.siem.insecure_allow_private_network_siem_target`,
  `evidence_delivery.webhook.insecure_allow_private_network_evidence_target` or
  `notifications.webhook.insecure_allow_private_network_notify_target`. It turns off the
  private-address check for that endpoint, CGNAT included.
- Notification channels and the notifications chat sink have no opt-out. A receiver for them
  must be on a public address.

The connect and OIDC outbound clients only refuse link-local addresses and are not affected.

## 6zr. A stale kek.salt.pending is removed with `admin encryption clear-stale-salt-pending`

Before: a `kek.salt.pending` that an interrupted `rotate-kek` left (and a successful server start
proved unused) refused every `admin backup` until it was moved out of the key directory by hand,
and the refusal left no audit record.

Now:

- `keyorix-server admin encryption clear-stale-salt-pending` (server stopped; `--dry-run` first)
  removes it, only when no `dek.key.pending` is present, no `rotate-kek` is running and the active
  key set opens with the current master passphrase without it. It records the removal as an
  `admin.encryption.clear_stale_salt_pending` audit event and refuses in every other case. The
  refusal text, the boot WARN line, `admin validate --posture` and `security.backup_refused`'s
  remedy name it instead of the manual move. A `dek.key.pending` is still never removed.
- A backup refused for a staging file is an `admin.backup_refused` audit event (`success=false`)
  when the database can be opened without changing anything: with the server stopped on SQLite,
  and only when the database is already at this binary's schema epoch. Otherwise the backup's
  stderr says it was not recorded; the refusal itself (exit 4) is unchanged.
- Because the refusal is now an audit event, an archive taken before a refused backup restores on
  the same host only with `--allow-rollback`, as after any audited admin action (SQLite;
  PostgreSQL has no witness and is not asked for it, section 7).

Nothing to do on upgrade. A wrapper that moved `kek.salt.pending` aside by hand keeps working;
switch it to the command to get the checks and the audit record.

## 6zs. Scripted restores, API callers and the Kubernetes sync agent

Changes that came with the changelog only, collected here so a script owner finds them.

- **`admin restore --overwrite-existing` no longer replaces a database that holds data
  (#4311).** A target with rows outside `system_metadata` (and audit rows other than the
  `admin_cli` bookkeeping) is refused with `the restore target database holds data (tables
  with rows: ...)` before anything is extracted or staged. To replace a deployment's data,
  add `--replace-existing-data`; on PostgreSQL those rows are deleted inside the load
  transaction, so back the target up first. `--overwrite-existing` alone is for re-running
  a restore into an empty, migrated database. SELF_HOSTING.md §5 has the full procedure.
- **`admin restore` refuses a target whose servers use a newer DEK rotation protocol
  (#4334)**, even with `--overwrite-existing --replace-existing-data --allow-rollback`.
  Every start with encryption on a local database now records `dek.rotation_protocol`
  (SQLite included). Restore with a binary at least as new as the target's servers, or
  into an empty data directory.
- **`total_reads` is opt-in on the secret versions listing (#3444).**
  `GET /api/v1/secrets/{id}/versions` returns `data.total_reads` only with
  `?include=total_reads`; gRPC `GetSecretVersions` only with `include_total_reads`.
  `keyorix secret versions` asks for it, so its output is unchanged.
- **Trusted proxies and token network allowlists written as `::ffff:a.b.c.d` (#4520).**
  A bare `::ffff:1.2.3.4` used to be parsed as the IPv6 network `::/32`; it now means that
  IPv4 host, and `::ffff:10.0.0.0/8` means the IPv4 network. A mapped prefix from /33 to
  /95 trusts and matches nothing. Stored PAT or machine-token allowlist entries of exactly
  `::ffff:a.b.c.d/32` are read as the host; re-issue any other `::ffff:` entry with a
  prefix below 96 using plain IPv4 CIDRs.
- **A user cannot mint a machine token with permissions they lack, and a restricted PAT
  cannot mint one at all.** Automation that mints machine tokens with a scoped PAT needs an
  unrestricted credential of a user who holds the permissions.
- **`POST /system/init` answers 400 for rejected admin details** (was 403); a wrong or
  missing bootstrap token stays 403 `InvalidBootstrapToken`.
- **Kubernetes sync agent.** Its config refuses unknown keys, naming the key and line
  (the keys it reads are listed in `docs/k8s-sync.md`); remove any extra key before
  upgrading the agent. The agent also checks the scope of what the server returns and
  needs a server that sends snake_case wire keys, i.e. v0.95.0 or newer: upgrade the
  server first.

## 6zt. PostgreSQL and MySQL dynamic-secret `admin_dsn`s must verify the server certificate

Until this release the operator's transport policy,
`dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport`, applied only to MongoDB
and Redis targets. From this release (#4374) it applies to PostgreSQL and MySQL targets too:
with the setting off (the default) an `admin_dsn` is accepted only if its connection verifies
the server certificate.

| Backend | Accepted | Refused |
|---|---|---|
| `postgres` | `sslmode=verify-full`; `sslmode=verify-ca` only with a root certificate installed on the Keyorix server (`PGSSLROOTCERT` or `~/.postgresql/root.crt`), since without one the driver checks the chain against the system trust store and no host name, so any public certificate passes | `sslmode=disable`, `allow`, `prefer`, `require`, and no `sslmode` at all (the driver's default is `prefer`). A `PGSSLMODE` environment value of the Keyorix server counts as if it were in the DSN. |
| `mysql` | `tls=true` | `tls=false`, no `tls` at all (the driver's default is plaintext), `tls=skip-verify`, `tls=preferred`, `allowFallbackToPlaintext=true` |

The check reads the connection settings the database driver builds from the DSN, not the DSN
text, so every spelling of these settings is covered.

**Who is affected:** project admins whose PostgreSQL or MySQL dynamic-secret configs use one of
the refused settings, which includes every PostgreSQL `admin_dsn` without `sslmode` and every
MySQL `admin_dsn` without `tls=true`.

What changes:

- **Creating a config or replacing its `admin_dsn` with a refused setting fails at once**, with
  an error that names the setting (for example `admin_dsn option "sslmode=prefer" is not
  allowed for postgres backends`), never the DSN.
- **A config stored before the upgrade keeps issuing for this release.** Every issue from it
  writes a `dynamic_lease.insecure_transport` audit event naming the config and the setting,
  and the server logs `WARNING: postgres admin_dsn has sslmode=prefer: ... accepted only during
  the upgrade grace period and will be refused in the next release`. In the next release issue
  from such a config is refused (`dsn.StoredSQLTransportGrace` is set to false).
- **Revoke and the expiry sweep keep working during this release** exactly as issue does. From
  the next release, with the setting off, revoke replaces the refused setting by a verified TLS
  connection instead of refusing; a target whose certificate the Keyorix server does not trust
  then fails the handshake and the lease stays `revoke_failed` with an error that names the
  setting.
- **With `dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport: true`** every
  setting is accepted, as before; each save writes a `dynamic_secret.config_insecure_transport`
  audit event, each issue a `dynamic_lease.insecure_transport` audit event, and each connection
  logs a WARNING that names the backend and the setting.

What to do, during this release:

1. Give the database server a certificate that the Keyorix server's system trust store
   accepts (an `admin_dsn` cannot name a CA file: `sslrootcert` is refused). For PostgreSQL
   a root certificate in the Keyorix server's `PGSSLROOTCERT` or `~/.postgresql/root.crt` also
   works.
   The decision is made on the server that saves or issues, with its environment: a DSN
   without `sslmode` saved while `PGSSLMODE=verify-full` was set, or one saved while the
   operator flag was on, counts as a stored one (soft period) once that changes.
2. Replace each affected `admin_dsn` with `sslmode=verify-full` (PostgreSQL) or `tls=true`
   (MySQL): `keyorix dynamic-secret set-admin-dsn <config-id>` (the DSN is read from
   `KEYORIX_DYNAMIC_ADMIN_DSN` or stdin, never the command line). Find the affected configs in
   the audit log (`dynamic_lease.insecure_transport`) or in the server log (the WARNING above).
3. Only if a target truly cannot use verified TLS (a legacy database on a trusted network),
   the operator can set `dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport:
   true` instead. It applies to every dynamic-secret backend, MongoDB and Redis included.

## 6zu. SQLite refuses to boot under a wrong-key DEK

Previously only a PostgreSQL-backed server verified, at start-up, that its Data Encryption Key
(DEK) is the DEK the database is actually encrypted under. A SQLite-backed server did not: a
populated SQLite database could be started under a different (wrong) DEK, after which new rows were
written under the second DEK and the rows written under the first became undecryptable once its key
set was gone.

From this release a SQLite-backed server performs the same check PostgreSQL already did:

- **New/empty database:** unchanged — the first boot records this DEK as the database's DEK.
- **Existing database upgraded to this release:** the first boot records this DEK's fingerprint as
  the database's DEK **only after** confirming this DEK can decrypt the newest encrypted secret
  version. There is no change to the `dek.key` file format; an existing key set loads unchanged and
  self-seeds. If this server's DEK cannot decrypt the database's own data, it refuses to start
  rather than seed a wrong epoch.
- **Wrong key set:** a server whose DEK is not the DEK the database is encrypted under now refuses
  to start, with an error that reports the two DEK *fingerprints* (HMACs, never key material) and
  tells you to restore the correct key files (`dek.key`, `kek.salt`) for this database — from the
  backup those keys were taken with, or by restoring the database and its key set together from one
  `keyorix-server admin backup` archive. Nothing secret is printed.

What has **not** changed: a SQLite DEK rotation (`keyorix-server admin encryption rotate`) keeps the
epoch consistent automatically, in the same transaction as the re-encryption, so a normal rotation
followed by a restart is accepted. A legitimate restore is unaffected: `admin restore` installs the
archive's database image and its key files together, so the restored epoch always matches the
restored keys. There is no runtime write-fence on SQLite (that remains PostgreSQL-only, since SQLite
is single node).

If you hit the refusal after an operator mistake (restored an old database but kept newer keys, or
copied the wrong key directory), start the server with the key set that matches the database — this
is the check doing its job, catching a mismatched key/database pair before it corrupts data.

## 6zv. REST and CLI answers that changed status or exit code

None of these changes what a caller may do; they change what a client sees. Check any script or
integration that matches on the old status.

| Request | Before | Now |
|---|---|---|
| Create a rejection-reason template, secret template, folder or alert escalation policy whose name exists; rename a secret template, group, notification channel or escalation policy onto a taken name; restore a deleted group, secret or project whose name a live one now has | `500` | `409`, body `{"success":false,"error":"ConflictError",...}` |
| `GET /api/v1/secrets/by-name` for an expired secret | `500` | `409 SecretExpired` (as `GET /secrets/{id}`) |
| `POST /api/v1/secrets/{id}/share` and `GET /api/v1/secrets/{id}/shares` for an expired secret (gRPC `ShareSecret`, `ListSecretShares`) | `500` (gRPC `Internal`) | `404` (`NotFound`), the same as an absent secret |
| A permission check hits a PostgreSQL disk error (SQLSTATE class 58) | `403 Insufficient permissions`, audited as a denial | `503`, retry |
| `POST /api/v1/secrets/{id}/transfer-ownership` by a machine identity; when the acting account cannot be read | `400`; (new check) | `403`; `503`, retry |
| `PUT /api/v1/secret-access-requests/{id}` by a refused actor | `500` | `403` |
| `POST /api/v1/connect/{name}/secret:read` and gRPC `ReadSecret` for a suspended account, or a failed account read | `502` (`Internal`) | `403` (`PermissionDenied`), `503` (`Unavailable`) |
| Create a secret with a tag holding a control character, NUL or invalid UTF-8 | `201`, secret left untagged (PostgreSQL) | validation error; fix the tag and resend |
| `POST /api/v1/projects/{id}/secrets/bulk-rotate` | failed items carry only `error` | each failed item also carries `code` (for example `audit_unavailable`, `permission_denied`); branch on `code`, not on the message |
| `keyorix user create`, `user update`, `invite send`, `system init` with an email the client would rewrite (`"a b"@example.com`, `Name <addr>`) | request sent with a changed address | usage error naming the flag, exit 2, nothing sent |
| `keyorix secret delete --id` when the lookup is refused or the secret is absent | `secret not found: %!w(<nil>)`, exit 1 | the server's message, exit 4 (permission denied) or 5 (not found) |
| `GET /.well-known/security.txt` and `/security.txt` on the server and the web image | the dashboard page, or `403` | `404` |

## 6zw. `admin restore` and `bundle import` refuse an archive with a damaged gzip tail

The archive readers now read the gzip stream to its end after the last entry, so the gzip checksum
is verified. An archive with a flipped byte in tar padding or in the gzip trailer, a truncated
trailer, or bytes after the stream used to restore or verify, because every entry's own SHA-256
still matched. It is now refused, before anything is written:

- `keyorix-server admin restore` (archive format v1 and v2): `archive gzip checksum mismatch -- the
  archive is corrupted or has been tampered with`. The target is left untouched.
- `keyorix bundle verify` and `bundle import`: `bundle: archive is corrupted or has been tampered
  with after its last entry`. A refused `bundle import` leaves `--dest` untouched.

What to do: copy the archive again from its source and compare its checksum with the one recorded
when it was made. Do not "repair" the file. An old backup that now fails this way was already
damaged; use the next older backup that restores. Take a fresh backup with the new binary after the
upgrade (`docs/operator/restore-failure-modes.md` lists the integrity checks `admin restore` makes).

## 6zx. The audit list hides scheduler heartbeats, and two anomaly rules count only reads

**Audit list.** `GET /api/v1/audit/logs` no longer returns the scheduler's `admin_job.*` "job ran"
events of actor `system` (one every 15 seconds on a demo config), and `total` matches the filtered
list. Pass `include_system_jobs=true` to list them; the Audit page has a "Show system job events"
checkbox for the same. An `action` filter on an `admin_job.*` event or a `request_id` filter lists
the matching row without the parameter. Export, `audit verify` and the chain head still cover every
row, so a script that counted rows from the list endpoint will now see fewer, and a script that
needs the heartbeats must add the parameter.

**Anomaly detection.** `frequency_spike` and `cumulative_rate` count only `read` actions of a
secret, with the same thresholds (more than 10 reads in 1 hour, more than 20 in 24 hours), and their
learned baseline (`baseline ~X` in the alert) counts only reads too. Before, they counted the
whole access log (create, update, rotate, delete, versions list, metadata read) while the alert
said "reads". Expect fewer alerts on secrets that are edited often, and some that fired on
mutations to stop. On SQLite, `cumulative_rate` no longer counts the last hour twice. Open alerts
and the stored history are not changed.

## 6zy. A change that cannot be recorded in the audit log is now refused

Since v0.97.0 more operations write their audit row in the same transaction as the change. If the
audit log cannot take the row, the change is refused and nothing is changed. Before, many of them
went ahead and only logged the failure (or printed a note and exited 0). This only shows during an
audit-database outage; nothing changes while the database is healthy.

**API clients and scripts.** These answer `503` with a `Retry-After` header and the error code
`audit_unavailable`, message `could not record the change in the audit log; nothing was changed,
retry` (gRPC: `Unavailable`): secret rotate (on demand, bulk and scheduled), copy, move, classify,
extend-expiring and ownership transfer, folder create, auto-rotate and retention overrides,
secret dependencies, environment clone and copy-secrets, OIDC binding and machine-token changes,
dynamic-secret config, lease issue and renew, membership and Connect ref-grant changes, break-glass
review, access-review attest, setup-link and invitation links, and the audit CSV,
compliance-evidence and access-log exports (nothing is exported). Retry after the audit database is
healthy. A bulk operation reports each refused item as failed with the same fixed message and does
not return the storage error. Revocations (deleting an OIDC binding,
disabling a dynamic-secret config, revoking a membership) are never blocked by the audit log.

**`keyorix-server admin` commands now exit non-zero** where they used to print `note: could not
record this action to the audit chain` and exit 0: `admin init`, `admin migrate`, `admin restore`
and the `admin encryption` commands (`init`, `rotate`, `rotate-kek`, `upgrade-aad`, `fix-perms`,
`clear-stale-salt-pending`, `migrate-provider`, `auth-encryption`). Look for these messages:

- `nothing was changed: the audit event could not be written before the action`: the command did
  nothing. Fix the database and run it again.
- `init completed, but it is not recorded in the audit chain; re-run `keyorix-server admin init` to
  record it` and the same for `admin migrate`: the work is done and the re-run only records it.
- `the restored data is committed, but the restore is not recorded in the audit chain yet`: the
  restore journal is kept and the server refuses to start until you run `keyorix-server admin
  restore --recover`, which writes the missing events (`docs/operator/restore-failure-modes.md`,
  step 6).

If a cron job or a deployment script ran these commands and treated exit 0 as success, it now fails
during an audit outage: that is the intended signal.

One run stays unrecorded: `admin init` on PostgreSQL before `admin migrate` has created the schema
(`docs/operator/known-limitations.md`).

## 6zz. Cleartext listeners on the network: refused outside proxy mode (ADR-126)

**What changes.** An enabled HTTP or gRPC listener without TLS on an address other than loopback
(`host: "0.0.0.0"`, `"::"` or a LAN IP; an unset host is 127.0.0.1 and is not affected) used to
start with one `WARNING` line unless `security.require_transport_tls` was set. It now refuses to
start, unless `server.certificates.source: proxy` says a TLS-terminating proxy is in front. This
holds for `--dev` configs too. A listener bound to an address other than loopback whose
`server.certificates.names` lists only loopback names is refused as well.

**Upgraded deployments get a grace period.** A deployment whose database already has users is
only warned, on every start, and `admin validate --posture` reports a `tls` deviation, until:

- it starts once without cleartext on the network (from then on the rule is enforced for good), or
- it runs release v0.100.0 or later, which refuses whatever the database says.

A fresh install is enforced from its first start. A build without a release version (a plain
`go build`) is enforced too.

**What to do**, one of:

- turn TLS on for the listener (`server.certificates`, or the listener's `tls` block);
- bind the listener to `127.0.0.1` (its `host` setting) if nothing else needs to reach it;
- behind a reverse proxy or load balancer that terminates TLS (the `server/config/production.yaml`
  shape with a non-loopback `host`), declare it:

  ```yaml
  server:
    certificates:
      source: proxy
    http:
      trusted_proxies: ["10.0.0.5"]   # every proxy / balancer address or network
  ```

**Proxy mode filters peers.** With `source: proxy`, a cleartext listener (HTTP and gRPC) answers only
loopback and the addresses in `server.http.trusted_proxies`. Any other peer is disconnected, logged
(at most one line every 10 s) and counted in `keyorix_proxy_peer_refused_total{listener}`. Start-up
refuses an empty list, or one that matches every address. Posture shows the ranges: a range that is
too wide reopens cleartext to it.

## 6zza. Four more config keys no code reads are deprecated

On every start the server now also prints `WARNING: deprecated config key: "<key>" is
deprecated and ignored ...` for each of these keys present in `keyorix.yaml`. No Keyorix
feature reads them, so nothing changes while they stay. Remove them before the next minor
release, which rejects them. None has a replacement: the setting never took effect.

| Key | Why it does nothing | What to do |
|---|---|---|
| `client.endpoint` | the server-side copy of the old thick CLI's setting; today's `keyorix` CLI keeps its server URL in its own config | delete the line |
| `client.timeout` | same | delete the line |
| `client.auth.type` | same | delete the line; keep `client.auth.api_key` if you set it (still read) |
| `audit.checkpoint_notary.type` | RFC 3161 is the only notary kind, so nothing reads the selector | delete the `type:` line under `checkpoint_notary:`; keep `enabled`, `url` and the rest |

No template or sample config written by `admin init` sets any of them. To check a file:
`grep -n -E '^client:|endpoint:|timeout:|type:' keyorix.yaml`, then look at the matches under
`client:` and `audit.checkpoint_notary`. Take a copy first (`cp keyorix.yaml keyorix.yaml.bak`),
edit with the server stopped, and confirm the warnings are gone from the next start's log.

## 6zzb. Three start-up refusals now exit 78 instead of 1

`keyorix-server` exits with status 78 (`EX_CONFIG`, an operator must fix it) for a
`KEYORIX_BOOTSTRAP_TOKEN` shorter than 32 characters, a PostgreSQL `session_replication_role` other
than `origin`, and two live projects whose names fold to the same value (`cannot backfill
projects.name_folded`). The messages are unchanged. `keyorix-server admin migrate` and the other
admin commands that open the database also exit 78 for the `session_replication_role` refusal; every
other admin failure still exits 1.

What to do:

- The shipped systemd unit has `RestartPreventExitStatus=78`, so it now stops instead of restarting
  every 30 seconds. If you wrote your own unit, add that line, and make sure your monitoring
  alerts on a stopped unit rather than on restarts.
- A wrapper script or init job that tests for exit status 1 from `keyorix-server` or `admin
  migrate` must also accept 78.
- Kubernetes and Compose restart policies are unchanged: the container still exits and is
  restarted by its policy, with status 78 in the container status.

The full status table and each refusal's fix are in `docs/operator/startup-refusals.md`.

## 6zzc. A server on the pre-rotation KEK is refused at start

From this release the database records which KEK it is under (`system_metadata["kek.epoch"]`, a
fingerprint, not key material). `admin encryption rotate-kek` and `admin encryption migrate-provider`
move it once the new key files are committed. A server that starts with the key files and master
passphrase (or key provider) from before such a change now refuses to start instead of signing the
audit state under the old audit key, which left `audit verify` reading BROKEN on every replica (#4992).

Upgrading needs nothing: the first server start on the new binary records the KEK it holds. If you
run several replicas with their own key directories, start a replica that holds the current key set
first, or rotate the KEK only after every replica runs the new binary.

What you see on a missed replica: `refusing to start: this server's KEK is not the KEK the database
is under: the database's KEK epoch is "kep-...", this server's KEK epoch is "kep-..."`.

What to do: copy the current `dek.key`, `kek.salt` and `keyset.manifest.json` from the host that ran
the key change to that replica, set the current master passphrase (or key provider), and restart it.

The key commands (`admin encryption rotate`, `upgrade-aad`, `rotate-kek`, `migrate-provider`,
`auth-encryption rotate`, `auth-encryption migrate`) and
`admin backup` refuse such a host the same way, before they write a key file, a row or an archive:
a DEK rotation there would leave a database no key set can start on, and its backup would restore
into a server that is refused at start.

If the current key set is lost and only the pre-rotation key files and passphrase are left, no
command re-anchors the epoch: every server and key command refuses that set. Manual recovery: stop
every server and key command on the database, delete the two rows
(`DELETE FROM system_metadata WHERE key IN ('kek.epoch', 'kek.epoch.next');`), then start one
server on the key set you keep; its first start records that KEK. Do this only when the current key
set is really gone: a replica still on it is refused from then on, and audit checkpoints signed
under the lost KEK's audit key read as another key epoch.

## 6zzd. Kubernetes dynamic secrets refuse a private `api_server` unless you allow it

A Kubernetes dynamic-secret config with an explicit `api_server` now goes through the same
dial-time address guard as the PostgreSQL, MySQL, MongoDB and Redis engines. If the host is, or
resolves to, a private or link-local address, issuing a credential fails with
`netutil: refusing to dial disallowed address <ip>` or `netutil: host "<name>" resolves to
disallowed address <ip>; refusing to dial`. Before, the engine ignored the setting and reached it.

What to do, if your cluster's API server is on a private address (the usual on-premises case):
set `dynamic_secrets.insecure_allow_private_network_dynamic_secret_targets: true` in `keyorix.yaml`
(its older name `dynamic_secrets.allow_private_network_targets` is a deprecated alias) and restart.
That restores the old behaviour for every dynamic-secret engine, so set it only if you already
accept private targets for the database engines. The in-cluster API address (no `api_server` set) is not
affected. A cluster on a public address needs nothing.

Check after the upgrade: issue one lease from each Kubernetes dynamic secret you use.

## 6zze. Private CA certificates are served (schema epoch 11)

**What changes.** `server.certificates.source: private-ca` now does what it says (ADR-126 §2.3):
the server creates a small private CA limited to `server.certificates.names` at its first start,
keeps the CA's issuer key in the new `tls_ca` table encrypted under the data encryption key,
serves both listeners a certificate from it (90 days, renewed 30 days before expiry without a
restart) and prints the CA fingerprint. Configs without `server.certificates`, or with another
source, behave exactly as before.

**First start in `private-ca` mode needs a passphrase source and an export path** (the default
`root_key: export` writes the root key, encrypted, to removable media and keeps no copy):
set `server.certificates.private_ca.root_key_export_path` to an absolute path on removable media,
and the passphrase in `KEYORIX_CA_ROOT_KEY_PASSPHRASE` (or `_FILE`) or a 0600 file named by
`root_key_passphrase_file`; or set `root_key: discard`. Without them the server refuses to start
(exit 78) and creates nothing. Later starts need neither; remove the passphrase source afterwards.
With several replicas on one PostgreSQL database, the first replica to start creates the CA
under the key-initialisation lock and the others use it.

**Schema epoch 11.** The `tls_ca` table is additive; this change leaves the compatibility floor
at 3 (the release that carries it still ends at a higher floor because of later changes: §7), so an
older replica keeps booting during a rolling upgrade. An older binary ignores the table and serves
its listeners' own `tls.cert_file`/`key_file`: after a downgrade, `private-ca` is not served.
`admin restore` keeps its strict rule: an epoch-10 binary cannot restore a backup taken by this
release, although the change is only an added table.

**DEK rotation** (`admin encryption rotate`) re-encrypts the CA's issuer key with every other
encrypted column. `keyorix-server admin tls status` prints the CA's fingerprint and the export
location at any time, from the database, without the keys (`--ca-pem` prints the CA certificate).

## 6zzg. SQLite now checks the DEK at start, and the schema epoch is unchanged

**New refusal on SQLite.** A populated SQLite database now records which DEK encrypts it (the
`dek.epoch` row in `system_metadata`, the same fingerprint PostgreSQL has had since v0.97.0), and the
server compares it at every start. Starting with a `dek.key` that is not the database's DEK is refused:

```
this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is "<fingerprint>", this server's DEK fingerprint is "<fingerprint>". The DEK was rotated on another host (or this host has another installation's key files): copy the current key files (dek.key, kek.salt) from the host that rotated before starting this server. ...
```

Before, such a server started and wrote rows under a second DEK. What to do: put the key files that
belong to this database back (the ones from the backup taken with it), then start. Do not delete
the `dek.epoch` row to get past it.

**First start after the upgrade.** An existing SQLite database has no epoch row. The first start
writes it, and only after the DEK has decrypted the newest secret version, so an install with the
right key files needs no action. `dek.key` and the other key files keep their format. A SQLite
`admin encryption rotate` keeps the epoch in step in the same transaction as the re-encryption.

**Schema epoch.** This change did not move the schema epoch. When it was written the epoch was
10 and the compatibility floor 3, as in v0.97.0, so the start-up schema check did not refuse a
v0.97.0 binary. That no longer holds for the release that carries it: later changes raised the
floor (to 16 on `main`, §7), and a v0.97.0 binary is refused on a database the newer release
has started against (`database declares a minimum compatible schema epoch of ...`). Roll back
by restoring the pre-upgrade backup with the v0.97.0 binary into an empty target (§7).

## 6zzh. OIDC providers whose token endpoint is on another host are skipped at start-up

Since #4738, OIDC discovery checks the `token_endpoint` the way it already checked
`jwks_uri`: it must be on the issuer's host and use https (http only for an http
loopback issuer). The code exchange also runs on the guarded discovery client now, so it
no longer follows a redirect to another origin.

Who is affected: an identity provider that serves its token endpoint from a different
domain than its issuer (Amazon Cognito is the common case). Okta, Microsoft Entra ID,
Keycloak, Auth0 and other providers with the token endpoint on the issuer host are not
affected.

What you see: at start-up the log has `SSO provider "<name>" discovery failed: discovery
token_endpoint host "<host>" is neither the issuer host "<issuer host>" nor listed in
token_endpoint_hosts; skipping`, and that provider is missing from the login page.

What to do: add the token endpoint's host to the provider's
`sso.providers[].token_endpoint_hosts` (see `docs/CONFIGURATION.md`)
and restart. No change is needed for any other provider.

## 6zzi. `keyorix-migrate vault plan-access` reports more policies as unmappable: re-run it

If you made a plan with `keyorix-migrate vault plan-access` from v0.97.0 or earlier and have not
applied it yet, make a new one. The planner now refuses to turn an allow into a Keyorix grant when
the Vault policy cuts it back or restricts it in a way Keyorix cannot express: a `deny` written with
the `+` segment wildcard, a `deny` in the built-in `default` policy or on an identity-templated
path, a deny in a policy the token cannot read (403) or in a JSON-format policy, the legacy
`policy = "deny"` shorthand, a `deny` listed next to `sudo`, and stanzas restricted by
`allowed_parameters`, `denied_parameters`, `required_parameters` or a wrapping TTL. Each is listed as
unmappable, category `deny-overlap` or `sentinel-or-templated`, instead of a create. Stanzas that
exist only inside `#`, `//` or `/* */` comments are no longer read. A Kubernetes auth role bound
only by a namespace selector is reported as `wildcard-identity` instead of being dropped.

What to do:

1. Re-run `plan-access`; `apply-access` re-derives the plan with the new rules and does not apply a
   grant from an older plan file that is now unmappable (it warns to re-run `plan-access`).
2. Decide each unmappable line by hand: grant what you intend in Keyorix, or leave it out.
3. If you already applied a plan made with v0.96.x or v0.97.0, run `keyorix-migrate vault
   audit-access`: it now lists the grants that release created because it did not see a deny, or
   read a commented-out stanza, as widened. Review and narrow them.

## 6zzj. DEK rotation protocol 3: never rotate with an older admin binary after this release has served the database

The DEK rotation now re-encrypts the private CA's issuer key (`tls_ca`, `server.certificates.source:
private-ca`) together with the other encrypted rows, and the rotation protocol recorded in
`system_metadata` (`dek.rotation_protocol`) is now 3 (#5097). The first start of this release raises it
from 2 to 3; it is never lowered.

- Do not run an older `keyorix-server admin encryption rotate` (an N-1 admin image, a pinned older
  release in a job or CI step) against a database a newer server has touched. A protocol-2 binary that
  reads the marker refuses with `this database records DEK rotation protocol 3 ..., this binary
  implements 2` and changes nothing; run the rotation with the servers' version. Binaries older than
  the marker (v0.96.x) do not read it at all: the rule in `docs/operator/key-rotation-runbook.md`
  ("never rotate with an older admin binary than the servers") still applies to them.
- What the refusal prevents: a protocol-2 rotation skipped `tls_ca`, deleted the old DEK and left the
  issuer key sealed under a key that no longer exists. Every `private-ca` replica then refused to start,
  and with `root_key: discard` the CA could not be recovered.
- Nothing to do for a database that was last served by an older release: the new binary rotates it
  (recorded protocol absent or 2, with or without a `tls_ca` table) and records 3.
- `admin restore` refuses a target recorded at 3 with an older binary in the same way (UPGRADING §6zs).

## 6zzk. admin restore no longer reads v1 backup archives

From the release that carries this note, `admin restore` refuses an archive in the retired v1 format
(physical, SQLite-only, written by `admin backup` before 2026-09-28) outright and changes nothing.
The v1 reader was removed, and there is no flag that brings it back.

Why: a v1 archive carries no manifest signature. Restore chose its reader from the archive's own
`format_version`, so a signed v2 archive whose database file was edited and relabelled `format_version: 1`
skipped the signature check altogether (KFZ-2026-186). Keeping the reader behind a flag kept the
unsigned path alive for no remaining user.

Who is affected: only an operator who still holds a v1 archive. Restoring a v2 archive is unchanged.

What you see: `backup archive "<path>" is in the retired v1 format, which this binary no longer reads ...`.

What to do: restore the v1 archive with a release that still reads it (v0.97.x, or any release before
this note's) into an intermediate SQLite database, take a v2 backup there, and restore that with this
release. The first hop of the SQLite-era upgrade therefore needs that older binary, not this one.

Sections 3 and 4 above show the first hop with the older binary.

## 6zzl. SSO-linked accounts can no longer sign in with a local password, TOTP or passkey

**What changes.** An account whose `external_id` starts with `sso:` is refused every local
sign-in: password, TOTP or recovery code, a passkey as second factor, and passwordless passkey
sign-in. Such an account was either created just-in-time by an SSO provider with
`auto_provision`, or is a local account that an SSO sign-in claimed by its verified email.
These accounts now sign in through their identity provider only, so disabling the user at the
IdP stops every new sign-in. Before this release the claimed account's old password (and any
TOTP or passkey it had) kept working after the IdP disabled the user. That was the local-login
part of SCIM-7 in `docs/security/threat-models/scim-and-sso-accounts.md`.

The refusal is the `401` that path already sends for a failed attempt (`Invalid credentials`
for a password, `Code not accepted.` for TOTP, `Assertion failed or challenge expired` /
`Passwordless login failed` for passkeys), so it reveals neither whether the credential was
right nor that the account is SSO-linked. On the password path a right password is counted
toward the account lockout exactly like a wrong one; the TOTP and passkey refusals happen
before the code or assertion is checked.

**Exception: global administrators.** An SSO-linked account that holds a global administrator
role (directly or through a group) keeps local sign-in, as the break-glass for an IdP outage.
Because disabling such an administrator at the IdP does not end their local sign-in, the server
prints a `SECURITY:` line at startup naming each one (`name (id N)`), and
`admin validate --posture` prints the same list as a warning (not a counted deviation). When one
of them leaves, suspend them in Keyorix as well: `keyorix user suspend --id <id>`.

**Who is affected, and what to do before upgrading.**

- Users who signed in once with SSO and still use their old local password, TOTP or passkey
  for the web UI or the CLI must sign in with SSO from now on. List the affected accounts
  (read-only):

  ```sql
  SELECT id, username, external_id FROM users
   WHERE external_id LIKE 'sso:%' AND deleted_at IS NULL;
  ```

- An install that has since disabled its SSO provider, or whose IdP is unreachable, leaves
  those non-administrator users with no way to sign in. Re-enable the provider, or, for a user
  who should keep local sign-in, an administrator can recreate them as a local account.
- Make sure at least one administrator can sign in without the IdP: either a local
  (non-SSO) administrator or an SSO-linked global administrator (listed at startup).

**Not changed.** Sessions and personal access tokens that already exist are not revoked by this
release; an IdP disable still does not end them (see "Offboarding an SSO / JIT account" in
`docs/CONFIGURATION.md`). SCIM-provisioned accounts (a bare `externalId`, deactivated by SCIM
itself) and local accounts that never signed in through SSO are unaffected.

**Supersedes.** The old "Group 3: an SSO-claimed native account keeps its local password" in
`docs/CONFIGURATION.md` ("Offboarding an SSO / JIT account") no longer holds except for global
administrators, as described above; that section now says so.

## 6zzm. Admin commands: no key generation by readers, backup refuses a newer schema, core dumps off

**What changes.**

- **Commands that only read the keys no longer generate missing ones.** On an empty or partial key
  directory, `admin backup`, `admin audit export-checkpoint-key` (and `accept-loss`, `repair-row`),
  `admin encryption status`, `validate`, `rotate --dry-run`, `key-secret export`,
  `auth-encryption status`, `auth-encryption validate` and the TLS
  step-up used to write a new salt, DEK or wrapped KEK. Now they fail, name each missing file and
  point at `admin encryption init`. A script that relied on one of them to create keys must call
  `admin encryption init` instead.
- **`admin backup` refuses a database a newer binary migrated.** When the recorded
  `schema_epoch` is above the binary's, the archive would lack every table the newer release added.
  The backup now fails before it writes anything. Run it with the binary that migrated the database.
  Released binaries up to v0.97.0 do not have this check, and nothing in the database can add it to
  them. Never back up with an older binary than the one that last ran `admin migrate` or started the
  server.
- **A committed `admin encryption rotate` shreds `<dek_path>.migrate-backup.*`.** These are the
  previous DEK wrapped under an older KEK or provider. Boot recovery of a rotation that committed
  also shreds them. Until a DEK rotation, `migrate-provider cleanup` is still the way to remove them.
- **Every `admin` command runs with core dumps disabled**, as the server does: RLIMIT_CORE=0, and
  non-dumpable on Linux, so a debugger without CAP_SYS_PTRACE cannot attach. A failure to apply this
  stops the command with exit status 1.

## 6zzn. `admin restore` and `admin audit accept-loss` read `audit.anchor_publication.dir`

Before: both commands read anchor directories only when they were passed with `--anchor-dir`. A
restore of an archive behind the configured directory's newest anchor succeeded without the flag.

Now: both commands read the configured `audit.anchor_publication.dir` whether or not
`--anchor-dir` is given (ADR-129 §5.1). `--anchor-dir` adds directories and does not replace the
configured one. What you will see:

- A restore of an archive behind the newest anchor in the configured directory is refused,
  naming the anchor file. To roll back on purpose, pass `--allow-rollback` and then run
  `admin audit accept-loss --first-broken-id <the anchor's head id>` before servers write new
  audit rows.
- A configured directory that is missing or unreadable on the host that runs the command refuses
  the command and names the setting. Mount the directory, or run the command with the config of
  a host that has it.
- A configured directory that is empty while the trail (for a restore, the archive's) records
  `system.audit_anchor_publication_enabled` refuses: anchor publication was on, so the anchors
  were removed or the wrong directory is mounted. Copy the anchor files back first.
- `--anchor-dir ""` is refused. Until now it read the working directory.

Nothing changes when `audit.anchor_publication.dir` is not set.

## 6zzo. Audit hash version 3: schema epoch 15; old replicas fail closed during a rollout

This release adds the column `audit_events.hash_version` and raises the schema epoch
and its compatibility floor to 15. The column is nullable, so PostgreSQL adds it
without rewriting the table, and existing rows are not changed or re-hashed.

- **An older replica that is still running fails closed; it no longer breaks the chain.**
  An older server writes audit rows without `hash_version`, and verification reports
  such a row after a version 3 row as BROKEN, a break that cannot be repaired in place.
  On PostgreSQL the first server of this release to start installs a trigger on
  `audit_events` that refuses that row (#6027). From then on an older replica behaves as
  it does when its audit store is unreachable. No row without `hash_version` is stored.
  The epoch-15 floor already makes an older binary refuse to start on an upgraded database.
  - **v0.97.0:** a change whose audit row it writes in the same transaction (secret
    create, update, delete, suspend and the other audited mutations), and a secret value
    read, fail with HTTP 503 (`audit_unavailable`, `Retry-After`) and the change rolls
    back with the refused row. An event it writes after the operation has already
    succeeded is not written, and its log shows `SECURITY: failed to persist audit event`.
  - **v0.96.x and earlier:** a secret value read fails (HTTP 500, "Failed to record audit
    trail"), but those releases write a change's audit row only after the change has
    committed, so the change (a secret create or update, for example) succeeds and its
    audit event is lost; the log shows `SECURITY: failed to persist audit event` for each
    one. Verification still reports VALID, because nothing was appended.
- **What you still have to do: replace every older replica.** A plain rolling upgrade
  (Helm `RollingUpdate` with `server.replicas` greater than 1) is now safe for the chain,
  but each old pod serves those errors, and leaves those events out of the trail, until
  it is replaced. **From v0.96.x or earlier**, where the lost events are changes that did
  happen, stop every old replica before the first server of this release starts (scale
  the deployment to zero, then upgrade), or count the `SECURITY: failed to persist audit
  event` lines in the old pods' logs as the record of what the trail is missing. Let the
  rollout finish (`kubectl rollout status deployment/<release>-keyorix-server`) and do not
  pause it, or pin an old replica, while the new version serves. The server logs of an old
  pod show the trigger's message, `refusing an audit row without hash_version after a row
  with hash_version 3`. Other orchestrators: replace every old server process; the order
  no longer matters for the chain.
- **Afterwards**, `keyorix-server admin verify-audit` (or `keyorix audit verify`) reports
  VALID.
- **SQLite** is a single process, so no older binary appends next to the new one, and the
  trigger is not installed there.
- Rows written before the upgrade keep `hash_version` NULL and verify as before.
  Their `machine_identity_id` is still recoverable but not tamper-evident; rows written
  after the upgrade hash it. A backup holding them restores as before: the trigger lets
  through NULL rows that come before the first versioned row.
- `keyorix-auditverify` from this release verifies databases and archives from earlier
  releases (the missing column reads as NULL). An older `keyorix-auditverify` reports a
  database holding version 3 rows as BROKEN; upgrade the verifier together with the
  server.

**Rollback.** v0.97.0 (schema epoch 10) is a released version. Once a server from this
release has started on a database, v0.97.0 and every other release below schema epoch 15
refuses to start on it (the floor), and that cannot be undone in place. The only way
back is to restore a backup taken **before** the upgrade (`keyorix-server admin backup
--output <path>`, run with the old version just before you upgrade) and run the old
version on the restored database. Take that backup first.

## 6zzp. Audit segment restart: schema epoch 16; stop every older replica first

This release raises the schema epoch and its compatibility floor to 16. Nothing in the
schema changes. The floor exists because of `admin audit restart-chain` (ADR-134): a
binary at schema epoch 15 reads a restarted chain's seal record as malformed. If such a
binary ran after a restart, its first checkpoint or verification tick would save a
discontinuity into the verification state that all replicas share, and every replica,
upgraded ones included, would read the chain BROKEN for good (#6027 F5).

- **From v0.97.0 or earlier:** nothing new. The floor-15 procedure in the note "Audit hash
  version 3" already stops every old replica before the first server of this release
  starts. No released binary is at epoch 15.
- **From a build at schema epoch 15** (a `main` build with audit hash version 3, before this
  release): stop every server, scale the deployment to zero, then start this release. Once
  a server or an admin command of this release has opened the database, an epoch-15
  binary refuses to start, with `minimum compatible schema epoch of 16` and `binary's
  schema epoch 15` in the error. On Helm, a pod of the old
  ReplicaSet that restarts goes into a crash loop on that error. Finish the rollout. Do
  not roll back the image.

**Rolling update across a restart-chain release, in order:**

1. Take a backup with the old version (`keyorix-server admin backup --output <path>`).
2. Stop every server. `restart-chain` takes the exclusive database lock, so it refuses
   while any server, old or new, is running.
3. Install this release on every host, together with `keyorix-auditverify` and the
   `keyorix` CLI. Older ones read a restarted chain BROKEN.
4. Run `keyorix-server admin audit restart-chain` (plan), then `--confirm`, with this
   release. Its first step migrates the database, which records floor 16.
5. Start the servers, all on this release.

**What each state looks like:**

| State | What you see |
|---|---|
| Upgraded replica after a complete restart | `GET /api/v1/audit/verify` status `restarted`. `keyorix-server admin verify-audit` prints RESTARTED (exit 7). |
| Epoch-15 binary started after this release opened the database | The binary does not start. The error is the floor refusal above. Nothing is written to the database. |
| Restart interrupted before it finished | BROKEN, with `is unfinished: run admin audit restart-chain --resume-seal <digest>`. Run that command with this release. |
| An epoch-15 binary ran after a restart (only possible with an earlier `main` build of the restart, which lacked this floor) | Every replica reads BROKEN with `audit verification state discontinuity (seal record) ... the audit_seals record is malformed`. A tick or a full verification does not clear it, and `accept-loss` cannot accept it (audit chain break runbook). Restoring the backup from step 1 returns the database to its state before the restart; rows written since are lost. |

**Rollback.** Once a server or admin command of this release has opened a database, every
binary below schema epoch 16 refuses to start on it, and that cannot be undone in place.
To go back, restore the backup from step 1 and run the old version on it.

## 6zzq. Per-principal request budgets are on by default

**What changes.** A server config without `server.http.ratelimit` and `server.grpc.ratelimit`
keys now limits each authenticated principal (user or machine identity) to:

| Transport | Requests per second | Burst |
|---|---|---|
| HTTP | 50 | 100 |
| gRPC | 25 | 50 |

Before, leaving the keys out left the budget off. The numbers are the ones the Helm chart's
`secureBaseline` profile and the shipped config templates already wrote, so an install from
those files sees no change. The budget is kept in the memory of each server process: with N
replicas one principal can make N times the budget in total, and a restart resets it.

**What a client sees.** A request over the budget is not processed. HTTP answers
`429 Too Many Requests` with `Retry-After: 1` and a JSON body whose `error` is `RateLimited`;
gRPC answers `ResourceExhausted`. `/health`, `/readyz`, `/api/v1/version`, `/status` and
`/metrics` are never limited. `keyorix_rate_limit_rejections_total{limiter="principal"}`
(HTTP) and `{limiter="grpc_principal"}` (gRPC) count the refusals, so you can see after the
upgrade whether any caller hits the budget.

**Check before you upgrade.** A job that makes many requests with one credential can now be
throttled: more than 50 requests per second sustained (or 100 at once) over HTTP, or 25 (or
50) over gRPC. Typical cases are a bulk import or sync with many mappings through one token.
Give such a job its own machine identity, make it retry on 429 after `Retry-After`, or raise
the numbers.

**Raise the budget.**

```yaml
server:
  http:
    ratelimit:
      requests_per_second: 200
      burst: 400
```

**Turn it off** (only when something in front of Keyorix already limits callers):

```yaml
server:
  http:
    ratelimit:
      enabled: false
  grpc:
    ratelimit:
      enabled: false
```

The server then logs a notice at start, and `keyorix-server admin validate --posture` reports
`server.insecure_disable_api_ratelimit` as in effect. Leaving the keys out no longer does.

**Stricter numbers.** While a budget is on, a written `requests_per_second` or `burst` of
zero or less now stops the server at start with a message naming the key and pointing to
`enabled: false`. Before, `requests_per_second: 0` silently turned the budget off and
`burst: 0` fell back to the rate. A `requests_per_second` written without `burst` still
behaves as before (burst equals the rate).

Reference: [Per-principal request budgets](operations/api-rate-limits.md).

## 6zzr. Sessions end 12 hours after login by default

`session.absolute_ttl` now defaults to `12h` (ADR-135 D1). Before, a config without it, or with it set to `""`, had no ceiling: a session could be refreshed forever. Now every new session ends 12 hours after sign-in, and the default 24h access window is cut to that. Users of the web UI see "Your session has ended. Sign in again to continue." on the sign-in page; the CLI answers `keyorix login` as the next step, as it does for any expired session.

- **Configs that already set a duration** (the shipped template writes `absolute_ttl: "12h"`): nothing changes.
- **Configs with no `session` block, or `absolute_ttl: ""`:** sessions now end 12h after sign-in. To keep sessions refreshable forever, set `absolute_ttl: "0"`. The server then logs at every start `WARNING: session.insecure_disable_absolute_ceiling is in effect (true) ...`, and `keyorix admin validate --posture` lists it as a deviation, like the other weakened settings.
- **An unparseable or negative value** is still refused at start-up; nothing reads it as "no ceiling" any more.
- **Sessions open at the upgrade:** a session created without a ceiling keeps working until its current access window ends (at most `access_ttl`, 24h by default). At its first refresh after the upgrade it gets a ceiling of its creation time plus `absolute_ttl`. If that time has already passed, the refresh is refused and the user signs in again; otherwise the session ends at that time. No database migration is involved. With `absolute_ttl: "0"` such sessions keep no ceiling.

## 6zzs. `audit.anchor_publication.dir`: operations on the directory are bounded; `accept-loss` publishes into it

Nothing to do unless the directory is very large or on a slow mount. Only servers with
`audit.anchor_publication.dir` set are affected.

- **Bounds.** A publication or look-up in the directory now gives up after 10 seconds. A read of
  the whole directory (the start-up check, the catch-up at start, every full verification) gives
  up after 10 seconds without progress (the listing or one file does not come back: a hung
  mount) or after 5 minutes in total. Before, a hung NFS mount held the checkpoint lock, and
  every checkpoint writer behind it, for as long as it hung.
- **New start refusal.** At start, a directory that does not answer within those bounds now
  refuses the start (`did not answer the start-up check`, or `the start-up check did not finish`)
  instead of hanging it. At runtime the same condition reads `not_proven` in `audit verify`.
- **Large directories.** The server never prunes the directory, and every read reads every file.
  On local disk 20,000 files read in about 3 seconds; on NFS each file costs several round trips
  (not measured here). At the default `audit_checkpoints.schedule` (24h) that is at most 365
  files a year; at `1h`, 8,760; at `15m`, about 35,000. If a read of the whole directory nears 5
  minutes on your mount, prune it as the "Sizing and retention" paragraph of `docs/CONFIGURATION.md`
  (section "Published audit anchors") describes; the start-up message names that section.
- **`admin audit accept-loss`** now writes one file into the configured directory: the
  checkpoint it signs for the surviving trail, published the way the server publishes. A
  publication failure prints a warning with the `admin audit export-checkpoint` command to run
  and never undoes the acceptance.

## 6zzt. `audit.anchor_publication.dir`: a relative or unclean path is now refused at config load

Only servers with `audit.anchor_publication.dir` set are affected, and only if the value is not an
absolute, clean path.

- **Before.** The config accepted any string. A relative path (`anchors`, `./anchors`) was refused
  later only if the start-up directory check failed on it; otherwise it was mis-resolved, following
  the working directory of whichever process started the server.
- **Now.** `keyorix-server` refuses to start (and `keyorix-server admin diagnose` and `admin migrate`
  refuse the config) with
  `audit.anchor_publication.dir must be an absolute path` or
  `audit.anchor_publication.dir must be a clean path (no '..', '.', repeated or trailing separators)`;
  the second message names the cleaned path to use.
- **What to do.** Set the key to an absolute path without `..`, `.`, doubled or trailing slashes, for
  example `/var/lib/keyorix-anchors` (not `/var/lib/keyorix-anchors/`). An empty or absent key (publication
  off) stays valid. The Helm chart already renders a clean absolute path.
- The start-up check that the directory exists, can be read and is writable is unchanged.

## 6zzu. Published audit anchors (`audit.anchor_publication.dir`, off by default)

Nothing changes on upgrade: the key is off by default, and a server without it starts and
verifies as before. On PostgreSQL, `admin validate --posture` now prints one informational
line while it is off: `audit anchor publication is off: a whole-trail rollback is not detected`.

To turn it on, create a directory outside the database's backup and snapshot set (on
Kubernetes, a volume every replica mounts), set `audit.anchor_publication.dir` to it and
restart. The first start on an existing trail publishes an anchor for the newest checkpoint
and writes one `system.audit_anchor_publication_enabled` audit event; with no checkpoint yet,
both follow the first checkpoint. From then on:

- a missing or unreadable directory refuses the start (it is not treated as empty);
- an empty directory reads BROKEN, because the trail holds the event;
- a rollback of the whole trail below the newest anchor reads BROKEN on the next start, in
  `audit verify` and in `admin verify-audit --anchor-dir <dir>`.

To turn it off again, remove the key. The event stays in the trail; a later start with the
key set and an empty directory then reads BROKEN, so copy the old anchors back first.
Details: [audit.anchor_publication.dir](CONFIGURATION.md#published-audit-anchors-auditanchor_publicationdir).

## 6zzv. The first start binds the audit trail to this deployment (ADR-127, #5291)

On the first server start after the upgrade, the server binds the audit trail to a new random
deployment id, once, in one transaction:

- it stores the `audit_deployment_id` row;
- it appends one audit event, `system.audit_deployment_bound`;
- with `storage.encryption` enabled, it writes a fresh checkpoint and high-water mark, re-signs the
  retention anchor and re-saves the verification state, all signed under the id.

The log says `audit trail bound to deployment sha256:<12 hex> (marker audit event #N)`. Every later
start and every other replica loads the stored id (`audit trail bound to deployment ...`). Nothing
needs configuring. After the binding, two deployments that share the key files no longer
authenticate each other's checkpoints and anchors, and `admin audit restart-chain` can plan a
restart (before this release it refused every server-written trail as "not bound to a deployment id").

If the trail does not verify at that start (a broken chain, a tampered high-water mark, an untrusted
seal record), the server logs `SECURITY: the audit trail was not bound to a deployment id ...`,
starts unbound, and tries again on every later start. Fix the cause first (see
`docs/operator/audit-chain-break-runbook.md`). Binding would re-sign the tampered artifacts, so it
is never done over a break.

**Upgrade every replica together.** Stop all replicas, then start the new ones. A replica of an
earlier release that runs after the binding signs and reads in the pre-binding form:

- it refuses to checkpoint ("latest checkpoint #N fails its signature under the current key
  version");
- it reads the online status `broken`;
- its verification state row makes `admin verify-audit` read BROKEN ("an artifact from before the
  binding was put back (downgrade)").

The same applies to a rollback to an earlier release after the first start. To recover, run the new
release on every replica, then run one full verification (`keyorix audit verify --full`, or
`GET /api/v1/audit/verify?full=true`). It reads `valid`, and checkpoints resume.

## 6zzw. Audit responses carry a notice once the chain was restarted (ADR-134)

Nothing changes for a chain that was never restarted: no response carries a new field, a new
line or a banner. A segment restart is written only by `keyorix-server admin audit
restart-chain --confirm --plan <digest>` (offline, never from the API), so this applies once an
operator has run one. What this release adds is the notice on the reading side:

- `GET /api/v1/audit/logs`, `/audit/search`, `/audit/export`: a field `data.integrity_notice`
  (`message`, `segments[]`, `unauthenticated`) when the seal row holds a restart record.
- `GET /api/v1/audit/export.csv`: a first line `# <message>`. A consumer that expects the header
  on line 1 must skip lines that start with `#`.
- `keyorix audit logs|search|export`: one line `audit integrity notice: ...` on stderr.
- The web Audit log page: a banner; its own CSV download carries the same first line.
- The evidence pack (`keyorix compliance export`): `segments[]` and `integrity_notice`.

A response that cannot read the seal row is HTTP 500, not a response without the notice.

Built with the write: the `RESTARTED` verdict and exit code 7 in `keyorix-server admin
verify-audit`, and the online status `restarted`. `keyorix audit verify` prints `RESTARTED` but
exits 1, not 7. Upgrade every replica and every CLI before the first start after a segment
restart: an older binary reads a restarted chain `BROKEN` and does not print the notice.

## 6zzx. Audit purge and KEK changes refuse while a segment restart is unfinished

A segment restart (`keyorix-server admin audit restart-chain --confirm --plan <digest>`) that
stopped part way reads `BROKEN` and names its record digest. From this release, while it is
unfinished:

- `POST /api/v1/admin/jobs/purge-audit-logs` (the retention purge, also when a scheduler calls it)
  returns **409** with a message naming `admin audit restart-chain --resume-seal <digest>`, and
  deletes no audit rows. Before, it ran.
- `keyorix-server admin encryption rotate-kek` and `admin encryption migrate-provider` fail with
  the same message before any key file is written: `dek.key`, `kek.salt` and the configuration are
  unchanged and no backup is left. Before, they ran, and the record could no longer be completed
  under the new key.

What to do: stop the server and run `keyorix-server admin audit restart-chain --resume-seal
<digest> --recovery-key -` with the digest from the message, then repeat the purge or the key
change. A scheduled purge that gets 409 can simply be retried on its next run after the resume.
Nothing changes for a deployment without an unfinished restart.

## 6zzy. The rollback witness is never lowered by the server; --allow-rollback resets it

On SQLite installs, the server no longer writes a lower high-water mark over `.audit-highwater-witness`. Suppose the database file is replaced by an older copy while the witness is not. The next checkpoint then records a verification failure (source `witness`): the audit status and `keyorix admin verify-audit` read BROKEN with "older copy".

What to do: a restore you intended goes through `keyorix admin restore --allow-rollback`. It now sets the witness to the restored archive's mark, and keeps the previous witness as `.audit-highwater-witness.pre-restore-<timestamp>` beside it. If you put a database file back by hand, the BROKEN status is the intended signal. Investigate it, then redo the restore with `admin restore --allow-rollback`.

## 6zzz. A password change is refused while the audit log refuses its row

`POST /auth/change-password` now records its `auth.password_changed` audit row in the same
transaction as the new password hash and the end of the caller's other sessions. If the audit log
cannot take the row (an audit outage), the request answers `503 audit_unavailable` with a
`Retry-After` header and the message "could not record the change in the audit log; nothing was
changed, retry". Nothing changes: the old password stays valid, a pending password-reset
restriction stays, and the caller's other sessions keep working. Before, the password was changed
and the other sessions ended first, and the row was written afterwards, best-effort; during an
outage the change succeeded with no audit row.

A wrong current password is still answered `401` and a password the policy refuses (too short,
reused) still `400`, outage or not; the `503` comes only after the current password matched.

What to do: nothing, unless a script or an account-recovery runbook changes passwords and treats
any non-200 answer as final. Retry a `503 audit_unavailable` once the audit log takes rows again;
the same request then succeeds. A user who must
change a password during the outage (for example after a forced reset) cannot until it ends.
Each delivered change still writes exactly one `auth.password_changed` row, now committed before
the response is sent.

## 6zzza. Offline admin commands and the first-admin bootstrap fail when the audit log is unavailable

These commands used to finish their work and then print `note: could not record this action to the audit chain` when the audit row could not be written. They now exit non-zero and leave nothing behind:

- `keyorix-server admin recover-admin`: nothing is reset and no one-time password is printed.
- `keyorix-server admin recovery-key rotate` (interactive and unattended): the previous key stays valid. The new key's sheet or `--recovery-key-file` is removed: destroy any copy of it.
- `keyorix-server admin backup`: the archive is removed. If removal also fails, the error names the file: delete it.
- `keyorix-server admin audit export-checkpoint-key`: no key file is written.

`POST /system/init` (first-admin bootstrap) answers `503 audit_unavailable` with a `Retry-After` header and creates nothing. The bootstrap token stays usable.

What to do: restore the audit log's writability (disk space, database permissions, or the cause named in the error), then run the command again. Scripts that treated the printed note as success now see a failure exit code.

## 6zzzb. The password-only login is refused while the audit log refuses its row

`POST /auth/login` for an account without a second factor now records its `auth.login` audit
row in the same transaction as the session. If the audit log cannot take the row (an audit
outage), the login is refused with the same `401 Invalid credentials` as a wrong password, and
the attempt counts toward the account lockout. Before, the session was issued and the row was
written afterwards, best-effort.

Logins with a second factor, a passkey or SSO already behaved this way, so during an audit outage
no new interactive login completes. Degraded break-glass (ADR-112 Amendment 6) is not a way in:
it is a role activation by a user who is already signed in. Sessions opened before the outage keep
working (`/auth/refresh` included), but an operator with no open session cannot sign in until the
audit log takes rows again.

What to do: nothing, unless you alert on `auth.login` rows. Each delivered password login still
writes exactly one `auth.login` row; it is now committed before the response is sent.

## 6zzzc. A retention purge on a broken audit chain keeps the break (v4 retention anchor)

Nothing changes for a healthy audit chain. Its purges write the same retention anchor as
before, and it keeps reading VALID.

If the chain does not verify when a retention purge runs, and the purge removes the broken
rows, the purge still runs. The anchor it signs now records the break in a new v4 layout.
From then on, the server (`GET /api/v1/audit/verify`, the compliance posture) and
`admin verify-audit` read BROKEN and name the first broken row. Before this release they
read VALID once the purge had removed the evidence. Later purges and `rotate-kek` /
`migrate-provider` keep the record. Another purge does not clear it; only a segment
restart (ADR-134) will.

Downgrade: a binary from before this release cannot read a v4 anchor. It ignores it and
reads the chain BROKEN from genesis. The exception is a trail where every row was purged
and no checkpoint was ever written: that reads VALID online and INDETERMINATE in
`admin verify-audit`, the verdict such a trail got before this release.

A chain that already reads BROKEN for a reason that is not tampering gets that state made
permanent by its next purge. That covers a retention anchor that is missing (a purge ran while
no checkpoint signing key was configured), one signed under a superseded key, and a chain
that is still in the old hash format. The next purge no longer re-anchors such a chain. It
records a purged break, and from then on only a segment restart (ADR-134) clears it. Before a
purge runs, run `keyorix audit migrate-chain-encoding` on an old-format chain. The server's log lines
for a missing or unverifiable anchor now say this, not that the next purge re-anchors.

Rolling upgrade and rollback: a binary from before this release cannot parse a v4 anchor. If
it runs a purge, it writes an older anchor over the v4 one, and the record of the break is
gone. On PostgreSQL the database refuses that write once a replica of this release has
started: the older purge fails and deletes nothing. Before this release, the database's
anchor trigger refused this release's own v4 write over a v2 anchor; the trigger is
rewritten at every start. An older replica that restarts during the rollout puts back its
own trigger body (no v4 guard) until a replica of this release starts again. Nothing
refuses the older purge on SQLite, or from a binary rolled back after the upgrade. Do not
let a binary from before this release run retention purges against a database this
release has purged.

## 6zzzd. SQLite `audit_durability: standard` now has a bounded loss window (`audit_sync_interval`)

Nothing to do. A SQLite server at `storage.database.audit_durability: standard` now runs a
background task that makes successful read-audit rows durable (an fsync of the `-wal` file) at most
every `storage.database.audit_sync_interval`, default `500ms` (ADR-112 Amendment 8, Decision 1).
Before, those rows stayed unsynced until the next write or checkpoint, with no time bound. The
start-up `INFO` line now names the interval instead of "no time bound on SQLite", and
`GET /api/v1/system/info` gains `security.audit_sync`. The section on audit durability still says
`standard` refuses to start on SQLite; that has not been true since Amendment 7, and SQLite
`standard` covers read audits only.

`audit_sync_interval` set on PostgreSQL or on SQLite `strict` refuses to start: remove it there.
SQLite `strict` (the default) and PostgreSQL are unchanged.

## 6zzze. A hung SQLite `-wal` fsync fails audit closed to strict

Nothing to do unless you alert on audit sync. This applies to a SQLite server at
`storage.database.audit_durability: standard`. If one fsync of the `-wal` file by the
`audit_sync_interval` task has not returned within three intervals (1.5s at the default `500ms`),
the server now:

- logs one `ERROR` that names the disk;
- counts the stall in the new counter `keyorix_audit_wal_sync_stalls_total` and in
  `keyorix_audit_wal_sync_failures_total`;
- moves audit durability to strict until restart, as three failed syncs in a row already did.

Every later audit commit then waits for its own disk sync. Before this change a disk that hung
instead of returning an error counted nothing and never failed closed, and
`GET /api/v1/system/info` and shutdown waited for the disk.

`security.audit_sync` in `GET /api/v1/system/info` gains `stalls_total` and, while a stalled fsync
has not returned, `stalled_since`. It answers while the fsync hangs. If the stalled fsync returns
later, a success is counted (`syncs_total`) and the rows it covered are durable, but audit stays
strict until restart. Shutdown no longer waits for a stalled fsync: it returns an error saying that
read-audit rows committed since the last sync may not be durable, and the process exits.

With a very short `audit_sync_interval` (for example `10ms`, deadline `30ms`), a slow disk can fail
closed even though it never truly hangs. That direction is safe (strict audit, slower reads). Keep
the interval at a few hundred milliseconds or more if your disk's fsync latency is not well below
three intervals. The section on audit failure behaviour in `docs/security/hardening-guide.md`
does not mention stalls yet.

SQLite `strict` (the default) and PostgreSQL are unchanged.

## 6zzzf. `admin verify-audit` with a key and nothing signed: INDETERMINATE (exit 2)

Nothing changes for a server that has started with its key: its first audit tick signs the
trail (checkpoint, high-water mark, verification state), and `admin verify-audit` with the
key reads VALID as before.

With the checkpoint key supplied, a non-empty trail that nothing signed in the database
authenticates now reads INDETERMINATE (`no_signed_trace`, exit 2) instead of VALID. You see it for:

- a database no keyed server has started on yet (built only with `admin` commands or a
  generator), or one whose checkpoints are turned off;
- the automatic verify-audit after `admin restore` of such a database, or of an older
  unsigned backup: the restore prints `INDETERMINATE` and does not fail; the first server
  start signs the trail, and verify-audit reads VALID from then on;
- a database whose checkpoints, high-water mark and verification state were deleted.

Scripts that treat any non-zero exit of `admin verify-audit` as BROKEN should test for
exit 1 (BROKEN) and handle 2 (INDETERMINATE). To prove such a trail, verify it against an
external anchor with `--anchor <file>` or `--anchor-dir <dir>`.

## 6zzzg. `admin recover-admin` / `admin reset-mfa`: the one-time password comes first

Both commands now print the one-time password and its `Expires:` line BEFORE they store it,
and only then the report (`Recovered admin account: ...` / `MFA reset for ...`, each now
followed by `The one-time password above is now set.`). The lines themselves are unchanged.
A script that takes the line after `One-time password` and matches the report line works
as before. A script that expects the report above the password must change.

Run with stdout closed (`>&-`) or sent to `/dev/null`, they now stop before reading the
recovery key and change nothing:

    Error: recover-admin: stdout is closed or a device that discards what is written, so the
    one-time password would be lost and the account left locked. Nothing was changed. Run it
    on a terminal, or send stdout to a file or a pipe

(`reset-mfa:` for the other command.) Previously the account was reset and the password
lost. A terminal, a pipe and a regular file are accepted. If a write to them fails, nothing
is stored.

## 6zzzh. API client secrets kept from old installs are re-sealed bound to their client ID

Current versions never write `api_clients.encrypted_client_secret`: API client creation stores
only a SHA-256 hash of the secret, and the admin-managed API-client issuance routes were removed.
The column is filled only on databases from installs that predate that removal. On those, the
next DEK rotation (`keyorix-server admin encryption rotate` or
`keyorix-server admin encryption auth-encryption rotate`), or
`keyorix-server admin encryption upgrade-aad` without rotating the DEK, re-encrypts each such secret with associated data naming its client ID, as legacy password-reset tokens
(`password_resets` rows from older releases; no current version writes that table) and, on those same pre-removal databases, any leftover API tokens already are, so an encrypted
secret copied onto another client's row no longer decrypts. Once the `service_accounts_purge_v1`
marker reads `empty` (see "Legacy service-account tables are checked at every start"), the
database holds no API clients or API tokens and this does not apply to it. The rotation summary counts these rows under the legacy AAD upgrades.

Rows sealed the old way are still read until that rotation runs; no operator step is needed.
A rotation now refuses a row whose secret was copied from another client
(`failed to decrypt api_client id=N`): delete or clear that row's `encrypted_client_secret`
and run the rotation again.

## 6zzzi. `bundle import` keeps working after the update signing key is rotated

**What changes.** Each `keyorix bundle import` writes `.keyorix-manifest.signed` into `--dest`.
The next import checks that file before it removes the files the earlier import staged. Until now
it checked the file only against the keys this CLI trusts. A CLI built after the update key was
rotated (it no longer trusts the old key-id), or a CLI whose copy of the old key has passed its
validity date, therefore refused every bundle into an existing `--dest`, including bundles signed
by the new key.

Now the import also accepts that file when the install-state record outside `--dest`
(`$XDG_CONFIG_HOME/keyorix/bundle-installs/`, `~/.keyorix/bundle-installs/` or
`KEYORIX_BUNDLE_STATE_DIR`) recorded its SHA-256 and key-id when it was imported. The output then
shows `previous import: signed by key-id <old>, which this binary no longer trusts (...); accepted
because the install-state record pinned it when <version> was imported on <date>`. Every NEW bundle
is still checked against the keys this CLI trusts: a bundle signed by a retired or expired key is
refused as before.

**What you may see.** The install-state record gets these fields at the first import with this
release. A `--dest` whose last import was made by an older CLI has a record without them. If the
update key is rotated before that `--dest` has had one import with this release, the next import
is refused. The message names the key-id, the version and release date of the previous import, and
the way out: move `--dest` aside and import into a new, empty `--dest`. If the new `--dest` has the
same path, add `--reset-install-state` and `--installed-version <running version>`. Nothing is
staged when the import is refused. The same refusal appears when `KEYORIX_BUNDLE_STATE_DIR=-`
turns the install-state record off, and when the file in `--dest` is not the one that was recorded.

**What to do.** Before you retire an update key, import one bundle with this release into each
`--dest`. After that, imports keep working once the old key is gone.

## 6zzzj. `keyorix bundle import` refuses older bundles, removes stale files and refuses non-regular entries

Air-gapped sites only. If you do not use `keyorix bundle import`, nothing changes.

- **Older bundles are refused.** Import refuses a bundle whose version is lower than the CLI's
  own version. `--force`, `--reset-install-state`, `KEYORIX_BUNDLE_STATE_DIR=-` and a new
  `--dest` no longer get it through. Use the new `--allow-older-bundle` flag only for a
  deliberate rollback, into a new, empty `--dest`; the override is printed in the output.
  Before: any validly signed bundle passed once the install state was reset.
- **Stale files are removed.** Importing over an earlier import deletes the files the earlier
  bundle installed that the new one does not ship, such as the previous `charts/keyorix-*.tgz`.
  Files the earlier bundle did not install, and anything outside `--dest`, are not touched.
  Directories left empty are kept.
  Each import now writes `.keyorix-manifest.signed` into `--dest`.
- **Action for an existing `--dest`.** A directory staged by an older CLI has no
  `.keyorix-manifest.signed`, so the first import into it is refused with "the previous
  import's signed manifest record at the destination cannot be verified". Move the old
  directory aside and import into an empty `--dest`, passing `--installed-version
  <running version>`. If the new `--dest` reuses the old path, also pass
  `--reset-install-state`.
- **Non-regular archive entries are refused.** Symlinks, hardlinks, devices, FIFOs and
  directory entries used to be skipped silently. Now verify and import refuse the whole bundle.
  Official bundles contain none.
- Verify and import print the signed release date and its age. A bundle more than 180 days
  old gets a warning.

Details: [docs/operator/airgap-bundles.md](operator/airgap-bundles.md).

## 6zzzk. exec key provider: the helper's stderr is no longer in the start error

When the `exec` key provider's command exits non-zero, the server's start error used to end
with `(stderr: ...)`, up to 200 bytes of what the helper printed on stderr. A helper can echo
the key or its own credentials there, so the error now names only the command and its exit
status:

```
exec key provider: command "op" failed (exit status 1); its stderr is not shown, as it can echo key material: run the command by hand to see its message
```

The helper's stderr is discarded. To see why it failed, run the configured `exec_command` by
hand as the user the server runs as. Nothing else changes: the accepted output formats (raw 32
bytes, hex, base64), the 30 s timeout and the 1 MiB output cap are as before.

## 6zzzl. `admin init` refuses a root-key export path inside the data directory

`keyorix-server admin init --certificates private-ca --root-key-export-path <path>` now applies at
init the rule the server applies at its first start: the export may not be inside the server's own
data directories (the directory of the config file, the working directory and the key directory
`keys/`), and may not already exist. Before, init accepted such a path, wrote the config, and the
server then refused to start:

    Error: --root-key-export-path refused, nothing was written: server.certificates.private_ca.root_key_export_path (<path>) is inside the server's data directory <dir>: the root key must leave this box; write it to removable media

What changes for you:

- A script that passes an export path inside the install directory now fails at `admin init` (exit 1,
  nothing written) instead of at the first server start. Point it at removable media or another
  location off the box, as before.
- A path on removable media, outside those directories, is accepted exactly as before.

## 6zzzm. `rotate-kek --force` refused next to PostgreSQL replicas; retention purges use the database clock

**Breaking for scripts that pass `--force`.** On PostgreSQL, `keyorix-server admin encryption
rotate-kek --force` and `admin encryption migrate-provider --force` now exit 1 with
`--force cannot override it for a KEK change on PostgreSQL` when another server (a replica) or
admin command holds the database's lock; before, they warned and changed the KEK anyway, and the
replica still on the old key files made audit verification read BROKEN on every replica. With
nothing holding the lock, `--force` changes nothing. What to do: run KEK changes offline: stop
every server that uses the database (every replica, on every host), run the command without
`--force`, then start the replicas with the new key files (docs/operator/key-rotation-runbook.md,
section 2, and docs/operator/j6-key-rotation.md). SQLite is unchanged.

**Retention purges on PostgreSQL now measure their cutoff against the PostgreSQL server's clock**,
not the clock of the replica that runs them (audit-log purge, soft-delete purge, compliance-record
purge, per-secret purge dates). A replica whose clock runs ahead no longer deletes rows inside the
retention window. If the database clock cannot be read the purge fails and logs the error, and
runs again at the next interval; it does not fall back to the host clock. Keep the database
server's clock synchronised (NTP), since it now decides what is old enough to delete. SQLite keeps
the host clock. No configuration change is needed.

## 6zzzn. A start never deletes a DEK rotation's dek.key.pending

Before: when a server started and the database held no DEK-rotation redo marker, boot deleted
`dek.key.pending`. If the rotation had committed its re-encryption in another database (a start
against the wrong DSN, or before the data volume was mounted), that file was the only copy of
the DEK the rows are under, and they were lost.

Now a start never deletes it:

- **The database records nothing** (no `system_metadata` row and no encrypted row: an empty or
  freshly migrated database, or one without schema): the start is refused with
  `the key directory holds dek.key.pending but the database has no DEK epoch and no encrypted
  data`. Start against the database the rotation ran on; that start finishes the rotation. If
  it really is the right database, move `dek.key.pending` out of the key directory (keep it)
  and start again.
- **Any other database without a matching marker** (one in use, a marker for another DEK, or
  `storage.type: remote`): the file is moved aside to `dek.key.unbound-pending-<UTC stamp>` in
  the key directory and the start goes on. If the DEK epoch check then refuses the start, its
  message names that file; putting it back as `dek.key` recovers the rows. Delete a moved-aside
  file only once the server runs healthy on the right database.

`admin encryption init` no longer generates a KEK file next to an existing wrapped DEK. Before,
with `dek.key` present but the provider's KEK file missing (`kek.salt` for the password provider,
the `wrapped_key_path` file for aws-kms, gcp-kms and azure-kms), init generated a new one, failed
to unwrap the DEK with it and left the new file in the key directory, where it had to be removed
before the real one could be put back. Now init refuses with `... is missing but key material
wrapped under it exists ... none is generated: restore <path>` and writes nothing, as the TPM
provider already did. Restore the file from backup (or mount the volume that holds it). Server
start is unchanged: it already refused this key set as incomplete.

With the default `storage.encryption.key_dir_lock` (the key-directory flock), a server started
with an empty key directory against a database that is already in use (it records a DEK epoch
or holds secret versions) is now refused before it writes any key file, with the same `refusing
to generate a new DEK` message `key_dir_lock: database` already gave. Before, it generated
`dek.key`, `kek.salt` and `keyset.manifest.json` there first and was refused only afterwards by
the DEK epoch check, which left a second, unrelated key set in that directory. Point the server
at the deployment's key directory (or restore the key set from backup); there is nothing to
clean up after the new refusal.

## 6zzzo. `recover-admin` and `reset-mfa` read the recovery key as the sheet shows it

`keyorix-server admin recover-admin --recovery-key -` and `admin reset-mfa` used to read exactly one
line of stdin, so the recovery key entered on the two lines the key ceremony and the recovery sheet
show it was refused as `recovery key does not match` and counted as a failed attempt. They now read
until they have all 52 symbols (dashes, spaces, line breaks and case are ignored) or the input
ends. What an operator sees:

- On a terminal the command prompts for the key and does not echo it; after a partial line it says
  how many symbols it has and waits for the next line (Ctrl-D ends the input, Ctrl-C stops without
  changing anything). Do not put the key on the command line: type or paste it at the prompt.
- Piped input (`age -d ... | keyorix-server admin recover-admin ... --recovery-key -`) works as
  before; a key split over several lines now works too.
- Empty stdin (or only blank lines) now fails with `no recovery key read from stdin` instead of
  `read recovery key from stdin: EOF`, and still records no attempt. A script that matched the old
  text must match the new one. A short or wrong key still fails with
  `recovery key does not match` and one audited attempt.

## 6zzzp. `admin recovery-key rotate` without a terminal needs `--recovery-key-file` or `--recipient`

**Who is affected:** anything that runs `keyorix-server admin recovery-key rotate` without a
terminal and reads the key from its output: an install script, a CI job, a compose or Kubernetes
entrypoint, `ssh host keyorix-server admin recovery-key rotate`, a command with `| tee` or `> file`.

**Before:** without a terminal, `rotate` stored the new key and printed it in plaintext to stdout.
The key ended up in a pipe or a log, and when stdout was closed nobody received it while the
previous key had already stopped working.

**Now:** unless stdin and stdout are both terminals, `rotate` exits 1 and changes nothing:

```
recovery-key rotate: no terminal, so the key would land in a log or a pipe. Run it on a terminal, or add --recovery-key-file <path> (a 0600 file outside the data directory) or --recipient <age1pq1...>.
```

**What to do:** pick one.

- Run it on a terminal (`ssh -t host ...`): the key ceremony shows the key and asks for one group
  back before the key is stored.
- Name a file for the recovery sheet:

  ```bash
  keyorix-server admin recovery-key rotate --config ./keyorix.yaml --recovery-key-file /mnt/usb/keyorix-recovery-sheet.txt
  ```

  The file must not exist, is created with mode 0600 and may not be inside one of the server's data
  directories (the config, database, key, TLS and secret-file directories). Stdout gets only
  `Recovery key stored (key id RK-..., generation N). Recovery sheet: <path>`. The key is on the two
  lines after `Recovery key:` in the sheet; print the sheet or move it to offline storage, then
  delete the file.
- Encrypt the key to an age recipient, as before: `--recipient <age1...> --output <file>`.

`--recovery-key-file` cannot be combined with `--recipient` or `--output`. The line that reports
success changed too: it is `Recovery key stored (key id ..., generation N).` for a first key and
for a rotation (before: `Recovery key generated (generation 1).` / `Recovery key rotated
(generation N).`). A script that matched the old text must be updated.

## 6zzzq. `admin restore --force` refuses while a server or key operation holds `dek.lock`

`keyorix-server admin restore` now takes the key-directory lock (`dek.lock`) after the database
lock and holds it until its journal is written, so that `admin init`, `encryption init` and
`auth-encryption enable` cannot create a DEK or salt beside the key set it installs. `--force`
still goes past a held database lock, but never past this one: a restore run with `--force`
next to a live server, a rotation or another key command on the same key directory now stops
with `refusing to restore: another process already holds the DEK lock` and changes nothing.

Stop the server (or let the key operation finish) and run the restore again. With encryption
disabled or `storage.encryption.key_dir_lock: database` no key-directory lock is taken.

A refused restore leaves an empty `dek.lock` in the key directory (and the key directory itself
if the restore created it), as every other key command does. It is safe to leave in place.

## 6zzzr. Update bundles and licence tokens use signed format 1; `bundle import` needs `--server-variant`

**What changes.** The update bundle manifest and the licence payload now carry `"format": 1`,
are decoded strictly, and are signed with a signature set that names the algorithm and key-id
of each signature ([security/signed-formats.md](security/signed-formats.md)). This release
reads only format 1. No published release embeds an update or licence key yet
([security/embedded-keys-caveat.md](security/embedded-keys-caveat.md)), so no signed bundle
or token in the field is affected. A bundle or token made by an earlier build (a test key, the
air-gap proof) is refused and must be made again with this release's tools.

**What you must do.**

- Add `--server-variant standard` (or `airgap` for the air-gapped server build) to every
  `keyorix bundle import` command. Without it the command stops with a usage error. A bundle
  that carries the other variant is refused and nothing is staged.
- A `--dest` staged by an earlier build holds `.keyorix-manifest.signed` in the old format, and
  the next import into it is refused (`previous import record`). Import into a new, empty
  `--dest`.
- Licence tokens: an earlier-format token shows `state: invalid` with a `signature:` reason, and
  the server runs the community baseline, as for any invalid licence. Issue a new token. A token
  must now carry `issued_at`. `keyorix license issue` and the `airgapkit` proof tool always set it.
- Bundle builders: `bundleverify.BuildManifest` writes `server_variant: standard`; set
  `ServerVariant` on the manifest for an air-gapped build (`airgapkit bundle-build
  -server-variant airgap`).

**What you see.** `keyorix bundle verify` and `bundle import` print a `server:` line, for example
`server:     keyorix standard`.

## 6zzzs. Secret versions stored without encryption are no longer readable when encryption is enabled

With `storage.encryption.enabled: true`, a secret version whose stored value is not encrypted (its
encryption metadata is empty) is no longer returned. A read, rollback, render or certificate
inspection of that version fails with `secret version <id> is not encrypted; encryption is enabled`,
and a DEK rotation (`keyorix-server admin encryption rotate`) stops with `secret version <id> is not encrypted`
instead of a deserialize error. Installs without encryption are not affected.

Installs that ran v0.87.4 or earlier with encryption enabled may hold such old secret versions;
those versions are no longer readable. To recover, re-create the secret value (write a new version
of the secret, or delete and re-create it); the new version is stored encrypted. A DEK rotation that
stops on such a row names its id; remove or replace that version, then rotate again.

## 6zzzt. `upgrade-aad` also binds API tokens, API client secrets and password-reset tokens

`keyorix-server admin encryption upgrade-aad` re-sealed only `mfa_secrets`,
`dynamic_secret_configs` and `dynamic_secret_leases`. Databases that went through releases up to
v0.91.0 can also hold `api_tokens`, `api_clients` and `password_resets` rows that
`auth-encryption migrate` encrypted without associated data; until now only a full DEK rotation
bound those to their owner or client ID. `upgrade-aad` now re-seals them as well, under the
current DEK, and its summary counts them.

New: `keyorix-server admin encryption upgrade-aad --dry-run` prints, per table, the encrypted rows
the command would re-encrypt and how many of them are still in the legacy no-AAD form, and writes
nothing. A row that cannot be decrypted fails the dry run the same way it would fail the real run.

No operator step is required. To close the exposure without a DEK rotation, run the dry run, then
`upgrade-aad`, with the server stopped.

## 6zzzu. Authentication budgets: exact under concurrency, counted per IPv6 /64

Nothing to configure. What changes for operators and clients:

- **IPv6 clients are counted by their /64.** The login (10 failed attempts per 15 minutes),
  password-reset (5) and SSO-start (20) budgets, the failed-token budget (burst 10, then 1 per
  second) and the per-principal limiter's fallback for a request without a principal now key an
  IPv6 address by its /64. Clients that share a /64 share these budgets. IPv4 is unchanged; an
  IPv4-mapped address (`::ffff:192.0.2.1`) counts as its IPv4 address. Audit events still
  carry the full address.
- **`keyorix-server admin clear-login-lockout --ip <IPv6 address>`** clears the budget of the
  address's /64 and says so: `cleared N counted login attempt(s) for IP 2001:db8:9:1::abc
  (counted under 2001:db8:9:1::/64)`. Attempts recorded before the upgrade under a full IPv6
  address no longer count toward any budget (the count now reads the /64 key) and expire with
  their 15-minute window, so an IPv6 client starts the upgraded server with an unspent budget.
- **Simultaneous bursts get at most the budget through.** A burst of login, password-reset or
  SSO-start requests from one address used to pass the budget check together; now at most the
  limit of them reach the credential check and the rest get 429 at once. A burst larger than
  what is left can get fewer than the limit through. Requests one after another are admitted
  up to the limit, as before. A client that fires parallel logins from one address may see
  429 sooner than before.
- **Failed-token 429 comes before the lookup.** Every request whose token is not cached
  reserves one unit of the failed-token budget before the database lookup and hands it back
  when the token is valid; with none left it is answered 429 (gRPC `ResourceExhausted`)
  without a lookup. So more than 10 simultaneous uncached lookups from one address or /64 get
  429 until the ones in flight finish; cached tokens are unaffected. A legitimate client behind
  the same address or /64 as such a caller may wait up to about a second, or get 429 and
  retry, for each uncached token; a token it already used successfully is served from the
  cache as before.
- **Connections.** The server does not limit the number of connections; set per-client and
  total limits at the load balancer and through the file-descriptor limit. See
  [the timeouts matrix](security/production-hardening-matrix.d/timeouts.md).

## 6zzzv. gRPC refuses a NUL character in a string field

The REST API has always answered 400 for a NUL character (U+0000) in the path, query or body of an authenticated `/api/v1` request. The gRPC API now does the same: a NUL in any string field of an authenticated request (nested messages, repeated fields, map keys and values, and every message of a client stream) is answered `InvalidArgument` with the text `request contains a NUL character in field <name>`, before the service handler runs. The text names the field and never repeats the content. A request without valid credentials still gets `Unauthenticated`.

Before, a NUL in such a field was accepted on SQLite and, on PostgreSQL, ended in `Internal` (SQLSTATE 22021).

The secret value itself is exempt, as on REST: `CreateSecretRequest.value` and `UpdateSecretRequest.value` may contain a NUL. A client that sent a NUL in any other string field (a secret name, a tag, a metadata key or value, a filter) must stop sending it.

## 6zzzw. Logout ends the step-up grant for restricted secrets

With `classification.restricted_requires_mfa_stepup` on, reading a restricted secret needs an unexpired MFA step-up grant. The grant belongs to the user, not to one session. Until this release it outlived a logout for the rest of its window (15 minutes by default): a personal access token of the user, or another browser session, could still read restricted secrets after the user signed out.

From this release, a logout (`POST /auth/logout`) and revoking one of your own sessions (`DELETE /api/v1/auth/sessions/{id}`, the Sessions page) delete every step-up grant of the user, the restricted-read grant and the re-authentication grant, in the same transaction as the session (ADR-135 D3). This happens also when the user has other live sessions.

**What users and automation will see.** Other sessions of the user stay signed in. The next restricted-secret read from any of them, or from a PAT of the user, is refused with `403` (`Access denied`, the same answer as before the first step-up), until the user confirms the factor again (`POST /api/v1/auth/mfa/stepup`, or a passkey sign-in). A CI job that reads restricted secrets with a PAT under a step-up opened by a person now stops working when that person logs out. Reads of non-restricted secrets are not affected.

**Audit.** The `auth.logout` and `session.revoked` rows now say that the user's step-up grants were ended. If the grant delete fails, the session is not deleted either and the request answers `500` (`503` while storage is unavailable), so the client can retry; a session is never ended with a grant left live.

Nothing to configure. Revoking a user's sessions as an administrator does not end their step-up grants yet; ADR-135 leaves that open. The description of `classification.restricted_requires_mfa_stepup` in `docs/CONFIGURATION.md` says the same.

## 6zzzx. A refused second-factor code now says how many attempts are left

`POST /auth/mfa/verify` (the TOTP or recovery code after the password) used to refuse with
`401 Invalid or expired code`. It now refuses with `401 Code not accepted.`, followed by the
account's lockout status:

- with attempts to spare: `Code not accepted. 4 attempts left before sign-in to this account is
  locked for 1 minute.`, and `details` carries `attempts_remaining` and `lockout_seconds`;
- once the account is locked: `Code not accepted. Sign-in to this account is locked; try again in
  1 minute.`, with a `Retry-After` header (seconds) and `details` carrying `retry_after_seconds`
  (and `locked_until` when the lock is stored).

The wording does not say the code was wrong, because a correct code whose login could not be
recorded (an audit outage) gets the same answer. The status is shown only on this step, which is
reached after the password was verified; `POST /auth/login` still answers an unknown user, a wrong
password and a locked account with the same `Invalid credentials`. With
`security.login_lockout.insecure_disable_login_lockout: true` there is nothing to count, and the
answer is the plain `Code not accepted.` with no `details` and no `Retry-After`.

What to do: a script or client that matched the text `Invalid or expired code` must match the
`401` status (or `Code not accepted`) instead. The `keyorix` CLI prints the server's message.

## 6zzzy. A password containing a NUL character is refused

The password policy now refuses any new password that contains a NUL (null, `\x00`)
character, on every path that sets one: the first-admin `/system/init`, setup-link
consume (`/auth/setup/consume`), user create, change-password and the admin
password checks. This rule is not configurable and applies whatever `password_policy`
you set.

Why: the request-body filter rejects any JSON body that contains a NUL with a 400.
A password set with one (possible through setup and init, which did not refuse it)
could never be sent back as the current password for change-password or a
re-authentication, so the account could not change its password or pass those checks.

**Action for existing installs:** none unless a user already has such a password.
That user still signs in only if their client can send the NUL; if they are locked
out of change-password or re-authentication, an administrator issues them a new
server-generated one-time password with `keyorix user reissue-one-time-password <user>`.
They sign in with it and must change their password at that login, and the new
password goes through the refusing policy. An administrator stuck on their own
account uses `keyorix-server admin recover-admin`. No data migration is needed or
performed.

## 6zzzz. Peer tokens of machines suspended or revoked before the lineage sweep

Suspending or revoking a machine identity now revokes every token its credentials issued for a
peer machine, and so does the suspension a project delete cascades to (AUTHN-LINEAGE-TAILS-1 and
-2). The sweep runs when the transition happens. Upgrading does not run it for transitions that
already happened, so a peer token issued by a machine that was suspended or revoked on an earlier
build stays valid, and reactivating the issuer or restoring its project does not change that. Tokens
issued on v0.97.0 carry no link to their issuer at all and cannot be found by any sweep.

If you suspended or revoked a machine identity that had issued tokens for other machines, list its
issuances with `keyorix audit search --action machine_identity.token_issued --actor <machine name>`
and revoke the tokens of each peer it names with `keyorix machine token list <peer> --project
<project>` and `keyorix machine token revoke <peer> <token-id> --project <project>`. The full
entry, with what each command shows, is in
[known-limitations.md](operator/known-limitations.md#machine-identities).

## 6zzzza. A role grant at a missing or deleted project or environment is refused

A project- or environment-scoped role grant now needs the project, and the environment when
one is given, to exist and not be deleted at the moment the grant commits. Otherwise the
server refuses it with HTTP 409 (gRPC `FailedPrecondition`) and writes nothing. This covers
adding a project member, changing a member's role, granting a role directly, approving an
access request and accepting an invitation at such a scope. Before this release the grant
row was written and authorized nothing until the project was restored, when it became live
with no one deciding it again.

Global grants are not affected. If an automation granted roles at project ids it had not
created yet, create the project first.

Enabling a dynamic-secret config under a deleted project was already refused; it is now also
refused when the delete commits while the enable is in flight. Disabling is never refused.

## 6zzzzb. SAML: an assertion with several different e-mail addresses is refused

**What changed.** Before, when a SAML assertion carried more than one value in the e-mail
attribute (several attributes with the configured e-mail name, or one attribute with several
values), Keyorix silently used one of them, chosen by the order the IdP wrote the attributes in.
With `sso.providers[].trust_asserted_email` that order decided which account the login linked to. Keyorix now
refuses the login when those values name two different addresses (compared after Unicode NFC
normalisation and lower case). Values that differ only in case, Unicode form or surrounding
blanks are one address and stay accepted. The refusal applies to every login of that assertion,
also when the account is found by the NameID.

**What you see.** The browser gets the usual generic "invalid SAML response" error. The server
log says why, without the addresses:

```
saml: provider "<name>": response refused: saml: assertion carries several distinct email values (after NFC and lower case) in its email attributes; the IdP must send one address
```

**What to do if your IdP sends several addresses.** Fix it on the IdP side, so that the attribute
Keyorix reads as the e-mail (`sso.providers[].saml.email_attribute`, by default
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`) carries exactly one address:

- Map the e-mail claim to a single-valued source attribute (the primary address, for example the
  user principal name or the `mail` attribute), not to a multi-valued one such as proxy
  addresses or aliases.
- Remove duplicate claim rules that emit the e-mail attribute twice from different sources.
- If the IdP must keep sending the other addresses, send them under another attribute name and
  leave the e-mail attribute with the primary address only.

Check with your IdP's SAML tracer (or the browser's SAML developer tools) that the assertion has
one `Attribute` with that name and one `AttributeValue` in it, then retry the login.

## 6zzzzc. Secret lists refuse a session without a second factor when a returned row belongs to a project that requires MFA

**What changes.** For a project with `require_mfa` set, `GET /api/v1/secrets/{id}` already
answered 403 `ProjectMFARequired` to an interactive session that had not confirmed a second
factor. The lists that can return rows of several projects now answer the same way when any
row they would return belongs to such a project: `GET /api/v1/secrets`,
`/api/v1/groups/{id}/shared-secrets`, `/api/v1/groups/{id}/shares`,
`/api/v1/secrets/quota-report`, `/api/v1/secrets/inventory.csv`,
`/api/v1/secrets/name-conformance`, `/api/v1/secrets/usage/most-accessed`,
`/api/v1/secrets/usage/unused`, `/api/v1/folders`, `/api/v1/rotation-policies`,
`/api/v1/rotation-policies/evaluate`, `/api/v1/rotation-policies/status` and
`/api/v1/rotation-calendar`. The whole response is refused; rows are not filtered out. This
matches the gRPC `ListSecrets`.

**Who sees it.** Only interactive sessions without a confirmed second factor (for example an
SSO login, or an account that enrolled after signing in), and only while a project in the
result requires MFA. PATs and machine tokens are not affected, and nothing changes for a
deployment where no project sets `require_mfa`.

**What to do.** Confirm the second factor for the session (`POST /api/v1/auth/mfa/stepup` with
an authenticator code, `keyorix mfa stepup` in the CLI, or passkey re-authentication; a
recovery code does not confirm the session), or enrol one first. A script that lists as such a
session can pass `project_id=` for a project that does not require MFA, or use a PAT.

## 6zzzzd. Sessions end at the configured ceiling; MFA-required projects need a second-factor session

**Session ceiling.** When `session.access_ttl` is longer than `session.absolute_ttl`, a session now ends at `absolute_ttl` instead of lasting the whole access window. With the shipped template (`access_ttl: "24h"`, `absolute_ttl: "12h"`) users sign in again 12h after login instead of 24h. To keep the old length, set `absolute_ttl` to the access window or to `"0"` (no ceiling; an empty or missing `absolute_ttl` now means 12h, see "Sessions end 12 hours after login by default").

**Per-project MFA.** A project with `require_mfa` now requires the session itself to have been opened with a second factor (TOTP, recovery code or WebAuthn). Sessions opened before the upgrade, SSO sessions and impersonation sessions do not carry one: their users get `ProjectMFARequired` (HTTP 403, gRPC `PermissionDenied`) on those projects and must sign in again with their second factor. An account that signs in only through SSO, with no local password and TOTP or WebAuthn, cannot open such a session yet and is refused on those projects until that is supported. PATs and machine identities are exempt as before.

**gRPC behind a proxy.** `server.grpc.trusted_proxies` now takes effect (it used to log a warning and be ignored). If it is set, the client address on gRPC calls from a listed proxy comes from `x-forwarded-for` / `x-real-ip`, which changes what the token IP allowlist and rate limits see. Remove the key if your gRPC proxy does not set these headers itself.

**Tokens minted by tokens.** A PAT created with a PAT, and a machine token one machine issues for another, are revoked with the token that created them. Suspending or revoking a machine identity also revokes the tokens its credentials issued for other machines; re-activating a suspended identity does not bring those tokens back, so issue new ones.

**Schema epoch 13.** Three nullable/defaulted columns are added (`sessions.second_factor`, `personal_access_tokens.parent_pat_id`, `machine_identity_credentials.issued_by_credential_id`); a rolling upgrade is safe.

## 6zzzze. A session row without an expiry is refused

A `sessions` row whose `expires_at` is NULL used to authenticate with no end, and kept a cached login alive. It is now refused as expired: the request gets HTTP 401 (gRPC `Unauthenticated`) and the user signs in again. Keyorix itself always sets `expires_at` when it opens, rotates or refreshes a session, so only a row written or edited outside Keyorix (a manual SQL edit, an external import) is affected.

`CleanupExpiredSessions` deletes rows with `expires_at` in the past and never matches a NULL row, so such rows stay in the table. They authorize nothing; to remove them, run `DELETE FROM sessions WHERE expires_at IS NULL;`.

A cached login is also no longer kept alive by a session row that belongs to a different user than the cached one: the request gets 401 "Invalid or expired token" and the cache entry is dropped.

## 6zzzzf. SSO no longer links a local administrator by its email

Breaking for installs that relied on it. A first SSO sign-in whose verified email (OIDC
`email_verified`, SAML with `TrustAssertedEmail`) matches a local account that has never signed
in through SSO is now refused when that account holds an administrator-tier role at the global
scope (admin-bypass role, canonical admin role or a role with `roles.assign`, directly or through
a group). The sign-in page shows "no Keyorix account matches this SSO identity", nothing is
linked and no account is auto-provisioned; the audit log gets an `auth.sso_link_admin_refused`
event and the server log a `SECURITY:` line naming the account id and the provider.

Nothing changes for an account an SSO sign-in already linked before the upgrade, or for an
account without such a role. To let an administrator use SSO, give their IdP user a different
email, let it sign in as its own account (auto-provisioning or SCIM), and grant that account the
role in Keyorix; keep the local account as the break-glass. See
[known-limitations.md](operator/known-limitations.md).

## 6zzzzg. SSO group joins and first email links are audited and fail closed

An SSO login that adds the user to an IdP-mapped group now writes `group.member_added`, and the first login that links an IdP identity to an existing local account by verified email writes the new event `auth.sso_linked`. Each row commits with the change it records. While the audit log is unavailable, such a login is refused: the group membership or the link is not stored and no session is issued. The OIDC callback and the SAML ACS answer, as for every SSO login error, with a `302` redirect to the SSO completion page whose URL fragment carries `error=` with the fixed sentence "could not record the change in the audit log; nothing was changed, retry"; there is no `503` status and no `audit_unavailable` code on these endpoints. A later login, once the audit log is writable again, applies the change. The same applies to the first SSO or SAML login of a SCIM-provisioned account, which clears `pending_first_login` and writes `scim.first_login_completed`. A group the user already belongs to writes no second `group.member_added` row. Other logins (no group added, no account linked, not a SCIM account's first login) are not affected. If you filter or alert on audit event types, add `auth.sso_linked`.

## 6zzzzh. SCIM can offboard SSO / JIT accounts (opt-in, `sso.providers[].scim_offboarding`)

**What changes.** Nothing unless you set the new provider key
`sso.providers[].scim_offboarding: true`. With it on, a SCIM `active=false` or `DELETE`
for one of that provider's `sso:` accounts (JIT-provisioned or SSO-claimed) deactivates
it and revokes its sessions and PATs, instead of being refused. Every other SCIM change
to those accounts stays refused.

**What to do.** If your IdP pushes SCIM deactivations, consider turning the key on for
it. "Offboarding an SSO / JIT account" in CONFIGURATION.md still describes the default
(key off); with the key on, the manual administrator steps there are needed only for
providers without it and for IdP disables that are not pushed over SCIM.

## 6zzzzi. SSO sessions can confirm a second factor for MFA-required projects

A project with `require_mfa` admits only a session that carries a second factor. Until now an SSO session could never carry one, so SSO users were refused on such projects even with TOTP or a passkey enrolled in Keyorix. Now the user confirms a factor Keyorix holds for the current session: an authenticator code on `POST /api/v1/auth/mfa/stepup` (the web app offers it on the refusal) or a passkey on `/api/v1/auth/webauthn/reauth/begin` and `/finish`. Only that session is marked, until it ends; a refresh keeps the mark. A recovery code does not mark the session. Each confirm writes an `auth.session_second_factor_confirmed` audit event; if that row cannot be written, the confirm fails and nothing is marked.

What you will see:

- The `ProjectMFARequired` message (HTTP 403, gRPC `PermissionDenied`) changed: it now names the two ways in (confirm for this session, or enrol first). Clients that match on the old exact text must match on the `ProjectMFARequired` code instead.
- `POST /api/v1/auth/mfa/stepup` from an account with no authenticator app enrolled answers HTTP 403 `SecondFactorNotEnrolled` (was 401). From an impersonation or setup-only session it answers 403 `SessionCannotConfirmSecondFactor`.
- A successful step-up or passkey re-authentication returns `data.session_second_factor` (true when the session was marked).

Nothing to configure. MFA done at the identity provider is still not trusted (no `amr`/`acr` setting). In a multi-replica deployment, another replica may refuse the confirmed session until its auth-cache entry expires (up to the cache TTL, 30 seconds by default); retrying succeeds.

## 6zzzzj. Passkeys: at most 20 per account, names at most 64 characters

**What changes.** `POST /api/v1/auth/webauthn/register/begin` and `/finish` now refuse with `409`
("passkey limit reached: delete a passkey before registering another") once an account stores 20
passkeys, disabled (clone-flagged) ones included, and `/finish` refuses with `400` a passkey name
longer than 64 characters after trimming (characters, not bytes; a name is never truncated). The
refusal comes before the password or step-up check and before the registration ceremony is used up.
The limits are fixed (`core.MaxWebAuthnCredentialsPerUser`, `core.MaxWebAuthnCredentialNameRunes`),
not configuration keys.

**What to do.** Nothing for normal use. An account that already holds more than 20 passkeys keeps
all of them and keeps signing in with them; to add another it must first delete passkeys until it
holds fewer than 20. A client that registers passkeys with names over 64 characters must shorten them.

## 6zzzzk. Schema epoch 17: leases record their issuer, and agent identities get short leases

**Who is affected.** Every install, at the schema level; behaviour changes only for
machine identities of type `agent` (ADR-061 Amendment 1).

**What changes.**

- The upgrade adds two nullable columns to the dynamic-secret lease table:
  `issued_by_user_id` and `issued_by_machine_identity_id` (indexed). The schema
  epoch moves to 17 and the compatibility floor stays at 16, so a binary of the
  previous release still starts against an upgraded database (mixed versions
  mid-rollout, or a one-release rollback); it ignores the new columns, and the
  agent lease rules below do not apply on it. Leases that exist before the upgrade,
  or that an older binary issues, keep empty columns: they stay
  revocable through the existing revoke and revoke-all routes, but no identity
  can revoke them through the new revoke-own route.
- An `agent` identity issues a lease from a config with
  `POST /api/v1/dynamic-secrets/issue?ref=<project>/<environment>/<config>` when a
  role granted to it there lists `dynamic_secrets.lease` (the `project_agent`
  role does). An admin role, `secrets.write` or the bypass flag does not let an
  agent lease. Users and other machine identities may use the route with
  `dynamic_secrets.lease` or `secrets.write`, as on the existing issue route.
- A lease issued by an `agent` identity lasts 900 seconds unless it asks for
  less, and never more than 3600 seconds. An `agent` identity cannot renew a
  lease (403), and can revoke only the leases it issued, on every revoke route:
  an agent that also holds an admin role no longer revokes other identities'
  leases or runs revoke-all.
- `GET /api/v1/agent/access` shows an `agent` identity which secret references it
  may read and which dynamic configs it may lease from; any other caller gets 403.

**What to do.** Nothing for users, service, CI or `automation` identities. If an
`agent` identity was used to renew leases or to revoke other identities' leases,
use a non-agent identity for that.

## 6zzzzl. AWS IAM rotation at the two-key limit

An IAM user can hold at most two access keys. When a user is already at that limit, the `aws-iam`
rotation backend now frees a slot only by deleting an **Inactive** key. Before, it deleted the
oldest key (or, failing that, the first listed) before creating the new one.

If both keys are Active the rotation fails without deleting or creating anything, and the error says
so. Deactivate or delete one access key for that user in AWS IAM (the one no longer in use), then
retry the rotation (on demand, or on the next scheduled run). Users with at most one key, or with an
Inactive key, rotate exactly as before. The `gcp-service-account` and `azure-app` backends are
unchanged.

## 6zzzzm. Keyorix Connect accepts `connect.read` held in the connector's owning project

Up to now, the Keyorix Connect read routes (`GET /api/v1/connect/connectors`,
`POST /api/v1/connect/{name}/secret:read`, gRPC `ConnectService.ListConnectors` and
`ConnectService.ReadSecret`) required `connect.read` at the global scope. As a
result, machine identities, which hold roles only in their own project, could
never use Connect. Now `connect.read` held in the project that owns a
`scope: project` connector also passes, for that project's connectors only. This
is the behaviour ADR-082 describes.

What changes on upgrade:

- **Nobody gains access by default.** Only `admin` and `system_admin` list
  `connect.read`, both at the global scope. No built-in project role does, and the
  permission bypass of `project_admin` does not count. Access through the project
  scope exists only where an administrator assigns a role that lists
  `connect.read` in a project.
- **Global holders see no change.** They still list and read every connector their
  ownership allows.
- **Machine identities can use Connect** once their role in their project lists
  `connect.read`, for that project's connectors.
- **A personal access token restricted to a project** now reaches that project's
  connectors when its owner holds `connect.read` there or globally. Before, such a
  token was refused on every Connect route.
- **Project MFA applies.** For access through the project scope, the owning
  project's MFA policy applies (ADR-037).
- **The refusal text changed.** The 403 (REST) and `PermissionDenied` (gRPC) text
  now reads:
  `Insufficient permissions: Keyorix Connect needs the connect.read permission, held at global scope or in the project that owns the connector, through a role that lists connect.read. No built-in project role includes it; ask an administrator to grant it.`
  It is the same for another project's connector and for a connector that does
  not exist. A script that matches the text should match the status code (403)
  instead.

Who can read what, and how to grant it: [Keyorix Connect access](operator/connect-access.md).

## 6zzzzn. A redis or mongodb admin_dsn that names no host is refused when edited or created

A dynamic-secret `admin_dsn` for a redis or mongodb backend with no host in the address (`redis://`, `rediss://:6379/0`, `mongodb:///db`) is refused with HTTP 400 `admin_dsn names no host: ...` when the config is created or its `admin_dsn` is edited. Such a DSN could never issue a lease: the client library fills in `localhost` and the egress guard refuses it. Give the host (`host:port`, or a comma-separated host list for mongodb).

Nothing stored is changed or deleted. At startup the log lists each stored config like this as `WARNING: dynamic secrets: config <id> stores a redis admin_dsn that names no host` (config ids only, the first 20, then a count); issue from it was already failing. Replace its `admin_dsn` with `PATCH /api/v1/dynamic-secrets/configs/{id}/admin-dsn`. A stored plaintext redis or mongodb `admin_dsn` (no `rediss://` / `tls=true`) is refused the same way when edited; see "Plaintext redis/mongodb and hostless postgres/mysql admin_dsn refused at save".

## 6zzzzo. Plaintext redis/mongodb and hostless postgres/mysql admin_dsn refused at save

A dynamic-secret `admin_dsn` that could never issue a lease is now refused when it is created or edited, with HTTP 400, instead of being stored:

- **redis or mongodb without TLS** (`redis://...`, `mongodb://...` without `tls=true`). Use `rediss://` or `tls=true` (`mongodb+srv://` already implies TLS). The message names the option and the fix, not the host: `admin_dsn option "no TLS (redis://)" is not allowed for redis backends: it can connect without TLS; use rediss://, or the operator can set dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport` (mongodb: `"no TLS (tls=true missing)"`, `set tls=true`). An issue from a stored config like this is now refused by Keyorix with the same message and HTTP 409 (before: HTTP 502 with a generic message, when the connection was refused). With that operator setting a plaintext save is accepted and audited as `dynamic_secret.config_insecure_transport`.
- **New with the operator setting: every lease issued from a plaintext redis or mongodb config writes a `dynamic_lease.insecure_transport` audit event, and the issue fails closed when that event cannot be written** (`ErrMutationAuditUnavailable`, nothing is minted), as it already did for postgres and mysql. Before, the engine only logged a WARNING. If the audit store is unavailable, such issues now fail until it is back.
- **postgres or mysql with no host** (`u:p@tcp()/db`, `u:p@/db`, `postgres:///db`, a key-value DSN without `host=`), with the message `admin_dsn names no host: ...`. Name the host; a unix socket path (`host=/var/run/postgresql`, `u:p@unix(/run/mysqld/mysqld.sock)/db`) counts.

Nothing stored is changed or deleted. At startup the log lists the stored configs that would be refused: plaintext redis/mongodb ones as `SECURITY: dynamic secrets: config <id> stores an admin_dsn ...` lines (issue from them already failed), hostless postgres/mysql ones as `WARNING: dynamic secrets: config <id> stores a <backend> admin_dsn that names no host` (the first 20, then a count). Replace the `admin_dsn` of each with `PATCH /api/v1/dynamic-secrets/configs/{id}/admin-dsn`.

A revoke of a lease on a mysql config whose password contains the text `compress=true` no longer fails.

## 6zzzzp. `keyorix-k8s-sync`: a 403 or an environment-list problem no longer removes a synced Secret

Before, the agent removed the synced key (and, with no key left, the whole target Secret,
with the default `pruneOnRevoke: true`) on any HTTP 403 and when the configured environment
was missing from the server's environment list. A proxy or ingress answering 403, a token
used from a network it is not allowed from, a misspelt environment name, an empty or
filtered list, or a login page served instead of the API could delete a live Secret. With
one target the mass-revocation breaker did not protect it.

Now the only answer that removes a synced copy is an HTTP 404 on the secret lookup or the
value read whose body carries `details.reason: "secret_not_found"` (the secret was deleted,
or this agent may no longer see it). A 403 of any kind, a 404 without that reason, and an
environment list that is a 404, lacks the environment or is not a well-formed list leave the
target Secret byte for byte as it is. The target is counted `failed`, retried with backoff,
and every pass logs `nothing was removed` and what to check.

What you may need to do: if you relied on removing an agent's grant to clear the cluster
copy, delete the secret in Keyorix instead, or remove the mapping (with `cleanup` on). Watch
the `failed` outcome (`keyorix_k8s_sync_secrets_total{outcome="failed"}`) to see a target
that is denied or misconfigured. Agent and server come from the same release; nothing in the
configuration changes. See [k8s-sync](k8s-sync.md) and the 2026-12-21 amendment of
[ADR-133](adr-133-k8s-sync-resolve-secret-by-name.md).

## 6zzzzq. `keyorix-k8s-sync`: agent and server must come from the same release

The agent used to find a secret's id by listing the whole environment page by page. It now asks
the server once, `GET /api/v1/secrets/by-name?name=...&project_id=...&environment_id=...`, then
reads the value as before ([ADR-133](adr-133-k8s-sync-resolve-secret-by-name.md)). A sync pass
makes at most three requests per mapping, however many secrets the environment holds.

What you must do: upgrade the Keyorix **server first** (or in the same step), then the agent.
Agent and server must come from the same release; the chart `keyorix-k8s-sync` follows the
server release, so installing both from the same release satisfies this. Nothing changes in the
agent's configuration, token or permissions: the new request needs the same `secrets.read` scope
as the list it replaces.

How the agent reads a 404: it treats it as "the secret is gone" (and, with the default
`pruneOnRevoke: true`, drops the key from the target Secret, removing the Secret when no key is
left) only when the server says so with the reason `secret_not_found` in the 404 body. A 404
without that reason (a server that does not know the lookup route, a proxy, a wrong `keyorix_url`
path) is a plain error: the agent reports that the server did not recognise the request, counts
the target as failed, and removes and changes nothing. Against such a server the agent fails the
same way on every pass until the server is upgraded; the synced Secrets stay as they are. The
other side of this: on a server that does not send the reason, a secret that was really deleted
is not pruned either.

What you will see in the audit trail: one extra `secret.metadata_read` event ("looked up secret"
in the activity view) per mapping per sync pass, next to the `secret.read` event the value read
already writes. At the default 5 minute interval that is 288 extra events a day per mapping. They
are not value reads: they do not count towards `total_reads` or the read-frequency anomaly rules,
and they stay audited even with `insecure_audit_skip_reads` set.

## 6zzzzr. `keyorix-mcp` needs an agent identity, and values are released by grant

**Who is affected.** Anyone who runs `keyorix-mcp` (an AI assistant reading secrets) with a
token that does not belong to an identity of type `agent`: a CI, service or `automation`
machine identity, or a personal token. This was the documented setup before ADR-061
Amendment 1 (`--type automation` or `--type service`, role `project_viewer`).

**What changes.** The server refuses every value read that arrives with the
`X-Keyorix-Client: keyorix-mcp/<version>` header from a non-agent identity: HTTP 403
`McpRequiresAgentIdentity`. The assistant is told:

```text
this token is not an agent identity; create one with `keyorix machine create --name <name> --type agent --project <p>` and use its token
```

An `agent` identity also does not receive a static secret's value until an administrator
grants it `project_agent_static_values`; until then it is refused with 403
`SecretValueNotReleasedToAgent`, and the assistant is told the command to ask for. An old
setup keeps listing secrets and stops returning values. Nothing else about the server,
the CLI or CI tokens changes: a CI identity used directly (not through `keyorix-mcp`) is
unaffected.

**Move an existing setup** (as a project administrator, replacing `assistant` and `default`):

1. Create the identity: `keyorix machine create --project default --name assistant --type agent`.
2. Give it the baseline role: `keyorix machine grant-role assistant --project default --role project_agent`.
3. Only if the assistant must read values, release them: `keyorix machine grant-role assistant --project default --role project_agent_static_values`.
   This releases every static secret in the project the identity may read. A `restricted`
   secret is never released to an agent while a restricted-secret gate is on.
4. Issue a token to a file: `keyorix machine token issue assistant --project default --name mcp --expires-in-days 30 --output-file ./mcp.token`.
5. In the assistant's configuration replace `KEYORIX_TOKEN` (or `KEYORIX_TOKEN_FILE`) with the new token.
6. Revoke the old identity or token: `keyorix machine revoke <old-name> --project default --force`.

**Upgrade the Keyorix server and `keyorix-mcp` together.** A `keyorix-mcp` of this release
passes no value to the assistant when the server does not mark its response with
`X-Keyorix-Agent-Policy: 1` ("the Keyorix server is older than this keyorix-mcp; upgrade the
server"), because a server older than the release gate would hand out every value.

Walk-through with real output: [howto-enable-mcp.md](howto-enable-mcp.md).

## 6zzzzs. Kubernetes operator: a 403 no longer removes a synced Secret

Before, the operator read every HTTP 403 on a value read without a recognised code as "access
revoked" and, with the default `prunePolicy: Delete`, deleted the target Secret (reason
`UpstreamSecretGone`). A WAF, an ingress, a proxy or a network rule answering 403 could delete
a live Secret.

Now the only answer that removes a synced copy is an HTTP 404 whose body carries
`details.reason: "secret_not_found"` (the secret was deleted, or this token may no longer see
it). A 403 of any kind leaves the target Secret byte for byte as it is, whatever
`prunePolicy` says: `Ready=False` with the new reason `KeyorixAccessDenied` (the message says
nothing was removed and what to check), one Warning Event `KeyorixAccessDenied`, the counter
`keyorix_operator_access_denied_total`, and a retry with backoff. Schedule, max-reads,
suspended and expired answers are unchanged.

What you may need to do: if you relied on removing a workload's grant to clear the cluster
copy, delete the secret in Keyorix instead, suspend it with *Also clear copies synced to
Kubernetes clusters*, or delete the `KeyorixSecret`. An alert on `UpstreamSecretGone` no longer
fires for a 403; alert on reason `KeyorixAccessDenied` or on
`keyorix_operator_access_denied_total` to see a refused read. Nothing in the CRD or chart
values changes. See [the operator guide](k8s-operator.md).

## 6zzzzt. Kubernetes operator: operator and server must come from the same release

The operator now treats an HTTP 404 from `GET /api/v1/secrets/value?ref=` as "the secret is
gone" (and, with `prunePolicy: Delete`, deletes the target Secret) only when the 404 body
carries `details.reason: "secret_not_found"`. The server adds that reason to the by-ref 404
for a secret that does not exist; `error`, `message` and `code` keep their values.

What you must do: upgrade the Keyorix **server first** (or in the same step), then the
operator. Against an older server, a secret that was really deleted is no longer pruned: the
`KeyorixSecret` shows `Ready=False`, reason `SyncError`, with a message saying the server did
not recognise the request and that operator and server must come from the same release, and
the operator retries with backoff. The target Secret keeps its last synced value until the
server is upgraded. The same message appears behind a proxy or with a wrong `keyorixURL` path
that answers 404; nothing is deleted in that case either.

A 401 never wipes, and since #5977 a 403 never wipes either (see "Kubernetes operator: a
403 no longer removes a synced Secret").

## 6zzzzu. `admin init` can choose how clients reach the server (opt-in; the default is unchanged)

**What changes.** `keyorix-server admin init` (ADR-126 §2.2) can write a `server.certificates`
block for a new config instead of the self-signed certificate. This is opt-in in this release:
**the default does not change.** Without a terminal and without `--certificates`, init writes the
same secure baseline as before, with a self-signed `certs/server.crt` and `certs/server.key`, and
prints a short note on how to choose another source. `private-ca` stays opt-in until the verifier
matrix of ADR-126 §3 (e2e VM and browsers) has passed.

- **On a terminal** init asks one question. Answer `0` keeps the self-signed certificate, the
  default in this release (the README, QUICK_START and quickstart-60s steps need that answer).
  The other answers are: only this machine, a LAN or air-gapped network (it
  asks the names and offers this machine's name and addresses, but never picks one for you), a
  proxy that does TLS (it asks the proxy addresses), or your organisation's certificate (it asks
  the files and checks them now). The public-internet answer writes source `acme` (see the note
  "ACME certificates are served"). `--tls-dns-name` alone skips the question and keeps the
  self-signed certificate.
- **To choose without a terminal**: `--certificates private-ca|acme|byo|proxy`, `--name <dns-or-ip>`
  (repeatable), `--root-key export|discard`, `--root-key-export-path`,
  `--root-key-passphrase-file` (both absolute paths), `--trusted-proxy`, `--byo-cert-file`,
  `--byo-key-file`, `--byo-ca-bundle-file`. There is no flag for the root-key passphrase: the
  server reads `KEYORIX_CA_ROOT_KEY_PASSPHRASE` (or `_FILE`). With `private-ca` and the default
  `root_key: export` the server refuses to start until it has a passphrase source and an export
  path on removable media, or `root_key: discard` is set.
- A chosen source seeds `server.http.allowed_origins` and `webauthn.rp_id` / `rp_origins` from the
  names (passkeys stay off until `webauthn.enabled: true`; an IP address is never a passkey
  identity). The seeded origins carry port 8080: change them too if you change
  `server.http.port`. A LAN name sets `server.http.host: "0.0.0.0"` (TLS stays on); a proxy config
  binds `0.0.0.0` and answers only `trusted_proxies`.
- Refused, writing nothing: a wildcard or unparsable name, a missing answer, a `byo` pair
  the server would not serve, `--certificates` (or its companions) together with `--dev`,
  `--secure-files` or an existing config, and `--tls-dns-name` together with `--certificates`.

**Unchanged.** Existing scripts that run `admin init` without flags, or with `--tls-dns-name`,
get the same config and certificate files as before; no action is needed. A person who runs a
bare `admin init` at a terminal now sees the question above and answers `0` for the same result.
An existing config is
never changed by init. `admin init --secure-files` keeps generating the self-signed pair, except
for a config that declares `server.certificates.source`, where it generates none (the server
supplies or validates the certificate). The container entrypoint gains an opt-in
`KEYORIX_CERT_SOURCE` (with `KEYORIX_TLS_DNS_NAMES`, `KEYORIX_TRUSTED_PROXIES`,
`KEYORIX_CA_ROOT_KEY`, `KEYORIX_CA_ROOT_KEY_EXPORT_PATH` and the `KEYORIX_BYO_*` files): when set,
it writes a new config with those options if none exists, and says so when one does. Without it
the entrypoint behaves as before.

## 6zzzzv. FIPS 140-only boot self-test refusal exits 78

Under `GODEBUG=fips140=only`, a server whose boot self-test fails now exits with status **78**
(operator action required), like the other refusals only an operator can fix. It exited **1**
before. The log line is unchanged:

    Refusing to start: fips140 self-test failed on <path>: <cause>

and it is now followed by the usual last line on stderr:

    keyorix-server: exit 78 (operator action required): the configuration or key material was refused; read the error above, fix it, then start the service again. Restarting without a fix will fail the same way.

What changes for you:

- The shipped systemd unit (`deploy/edge/keyorix-server.service`, `RestartPreventExitStatus=78`)
  stops after this refusal instead of retrying it every `RestartSec=30`. Retrying never helped:
  the build or the `GODEBUG` setting has to change first.
- A script, health check or supervisor rule that tests for exit status 1 to detect this
  refusal must test for 78 instead. Matching the log text `fips140 self-test failed on` works
  as before.

Nothing changes outside `GODEBUG=fips140=only`: the self-test does not run there.

## 6zzzzw. Helm: the server pod's init containers now request their full CPU limit

**What changes.** The `prepare-files` (secureBaseline) and `prepare-keys` (`server.keysSecret`)
init containers of the server pod used to request `10m` CPU with a `100m` limit. They now request
`100m`, so every container of the pod has requests equal to limits for CPU and memory and
Kubernetes classifies the pod as Guaranteed (it counts init containers too; ADR-100). The limits
are unchanged and there is no new value to set.

**Who notices.** A node must be able to reserve the larger of the init request (`100m`) and the
server container's requests (1 CPU by default) for the pod, so with the default sizing the
scheduling footprint does not change. Only a release that lowered `server.resources` below
`100m` CPU sees the pod's effective request rise to `100m`.

**Check after upgrading:** `kubectl get pod -l app.kubernetes.io/component=server -o jsonpath='{.items[*].status.qosClass}'`
prints `Guaranteed`.

## 6zzzzx. Helm: `secureBaseline.enabled=false` is refused by a server image from v0.98.0

**What changes.** With `secureBaseline.enabled=false` the chart renders the server listener on
`0.0.0.0` without TLS. Since the cleartext rule (ADR-126, §6zz) a server from v0.98.0 refuses to
start with that: the pod exits 78 and crash-loops, with `transport security: the HTTP listener on
0.0.0.0 serves cleartext (no TLS) on an address other machines can reach ...` in its log. A fresh
install is refused from its first start. A release whose database already has users is only
warned on every start, until v0.100.0, which refuses it too.

**The chart does not offer a way around it, on purpose.** There is no value that sets a certificate
source or allows cleartext. Keep `secureBaseline.enabled=true` (the default since chart 0.96.0).
`false` stays right for one case: an `image.tag` of v0.95.3 or older, whose server has neither the
baseline nor the rule. Moving such a release to a newer image means removing the `false` in the
same upgrade.

**Check before upgrading the image:** `helm get values <release> -a | grep -A1 secureBaseline`. See
`deploy/helm/keyorix/README.md` and `deploy/helm/keyorix/values.yaml`.

## 6zzzzy. Legacy service-account tables are checked at every start

The service-account API was removed in v0.87.0, and no authentication path has accepted a service-account
client or token since. The `api_clients` and `api_tokens` tables are kept only so a database that still
has rows from an older release keeps migrating and rotating keys. At every start the migration counts the
rows of both tables (one `COUNT` each, inside the migration, which PostgreSQL serialises across replicas with an advisory lock,
so two replicas starting together are safe) and records the result in `system_metadata`:

| Rows | What you see | `system_metadata` key `service_accounts_purge_v1` |
|---|---|---|
| none in either table | nothing | set to `empty` |
| any row in either table | one log line starting `WARNING: legacy service-account tables are not empty`, with the row count of each table (never row contents) | removed |

The start never fails because of this and no row is changed or deleted. Nothing is required of you. If the
warning appears, take a backup, review the rows and, if you do not need them, delete them with
`DELETE FROM api_tokens; DELETE FROM api_clients;`; the next start then sets the marker. Once the marker
reads `empty`, the database holds no API tokens or API clients, so the key-rotation rows and the
`upgrade-aad` step for them do not apply to it.

The marker is re-evaluated on every start, so restoring an old backup that carries rows clears it again.
The models and the key-rotation sweep for these tables are still shipped; they are removed in a later
release only for installs whose marker reads `empty`.

## 6zzzzz. Private CA: posture deviation and daily warning from 180 days before the CA's end

With `server.certificates.source: private-ca`, `keyorix-server admin validate --posture` now
reports a `tls-certificate` deviation (and exits non-zero) from 180 days before the private CA's
end, and the server logs `WARNING: the private CA expires on <date> (<n> days left)` once a day.
The CA's end is the earlier of its root's and its issuer's end; `admin tls status` shows the
fingerprints, posture prints the date. A CA created by this release's defaults lasts 5 years, so
no install sees the deviation before 180 days ahead of that.

To clear it, rotate the CA before its end: `keyorix-server admin tls rotate-ca --confirm`, install
the new root (`admin tls status --ca-pem`) on every client, then
`keyorix-server admin tls rotate-ca --activate --confirm` and re-pin each CLI with the printed
`keyorix login --ca-fingerprint` command.

A server that refuses to start because its CA has ended now says
`the private CA expired on <date>` in its refusal. Nothing else about start-up changed: it refused before too.

## 6zzzzza. Private CA rotation, and two roots in export_ca_file while one is staged

Installs with `server.certificates.source: private-ca` can now replace their CA with
`keyorix-server admin tls rotate-ca` (staged by default; see its `--help`). While a rotation is
staged, `server.certificates.private_ca.export_ca_file` and `admin tls status --ca-pem` hold two
PEM certificates, the current root first and the next one second, so clients trust both before the
switch. A tool that reads that file and expects exactly one certificate must accept a bundle. After
`rotate-ca --activate` the file holds the new root only (from the next start).

A server that refuses to start because its configured names no longer match its CA now names the
fix: `keyorix-server admin tls names add|remove` stages a CA for the new names and
`admin tls rotate-ca --activate --confirm` switches to it.

## 6zzzzzb. Web nginx access log masks setup tokens and OIDC code/state; ingress-nginx access log off by default

- **Docker image and Helm web pod:** the access log format changes from `main` (Docker
  image) or nginx's built-in `combined` (Helm) to `keyorix_masked`. The fields are those
  of `main`; for the Helm pod that adds a trailing `"$http_x_forwarded_for"` field to
  `combined`. The request field now shows `/auth/setup/[MASKED]` for old setup links and
  `<path>?[MASKED]` for SSO/SAML URLs and for any query with a `code`, `state` or
  `*token` parameter. The Referer field is masked the same way. Log parsers that read
  the old fields keep working. Anything that matched on the raw query of those URLs
  sees `[MASKED]` now.
- **Helm Ingress (`ingress.enabled=true`):** the chart now adds
  `nginx.ingress.kubernetes.io/enable-access-log: "false"`, so ingress-nginx stops
  logging requests for this Ingress. Its log format cannot be masked per Ingress. To
  keep the controller log, set `ingress.controllerAccessLog=true` and mask it in the
  controller's `log-format-upstream`, or set the annotation yourself in
  `ingress.annotations` (your value wins).

Details and the masking rules: [proxy access logs](operator/proxy-access-logs.md).

## 6zzzzzc. `security.require_transport_tls` now accepts `server.certificates.source: proxy`

With `server.certificates.source: proxy` the cleartext listener is the intended shape (TLS ends at
your proxy or load balancer), so it no longer conflicts with `security.require_transport_tls: true`.
Before, the server refused to start on that combination ("listener has no TLS but
security.require_transport_tls is set") and `keyorix-server admin validate` reported a `tls`
deviation, which is why the proxy topology (`server/config/production.yaml`) had to set
`require_transport_tls: false`.

**What to do:** if you set `require_transport_tls: false` only because of the proxy, you can set it to
`true` now. Nothing else changes; leaving it `false` keeps working.

What the requirement means in proxy mode, and what it does not:

- It is met only while `server.http.trusted_proxies` is a list the server can enforce. The server
  then answers only loopback and those networks on the TLS-less listener (HTTP and gRPC, on any bind
  address) and closes every other peer before reading a byte. An empty list, an entry that is not an
  IP or CIDR, or entries that together match every address are still refused at start, with the
  requirement on or off.
- The hop from the proxy to the server stays cleartext. The requirement says "no client can reach the
  cleartext listener except through your proxy", not that the hop is encrypted. If that hop crosses a
  network you do not control, use `source: private-ca`, `byo` or `acme` and keep TLS on the listener.
- With any other source (`private-ca`, `byo`, `acme`, or none) a listener without TLS is still
  refused when `require_transport_tls` is set.

`keyorix-server admin validate` reports a proxy-mode cleartext listener as informational (the existing
"TLS terminated at proxy" line) whether or not the requirement is set.

## 6zzzzzd. `admin restore` refuses a SQLite database path containing `?`

`keyorix-server admin restore` now stops before changing anything when `storage.database.path`
contains a `?`. The server opens only the part before the `?` (the rest is read as connection
parameters), and such a restore never completed: it failed part way, possibly after writing into
the live database.

To restore, set `storage.database.path` to the database file's own path, the part before the `?`
(if the file's real name contains a `?`, move or rename it first), and run the restore again.

## 6zzzzze. A running server stops when a newer release raises the schema floor

From this release on, a running server re-reads the schema compatibility floor
every `storage.database.schema_floor_check_interval` (default `10s`). Suppose one
replica runs a release that raises the floor above this release's schema epoch
(the release notes say so) and migrates the shared database. Each replica still on
this release then logs `ERROR: ... minimum compatible schema epoch of N ... above
this binary's schema epoch M ...`, finishes its in-flight requests and exits with
status 1. Your supervisor's restart of the old binary is refused, as before. Roll
the remaining replicas onto the new release.

Nothing changes for an upgrade that does not raise the floor: a newer
`schema_epoch` alone does not stop an older replica. A database that cannot be
read (an outage, a failover) never stops the server through this check. It logs
`WARNING: could not re-read the schema compatibility floor (...)` with a count,
and logs a recovery line once reads work again.

The check narrows the window after a floor raise; it does not close it. An old
replica can still write for up to one interval plus its shutdown time. Where the
release notes ask you to stop every server before upgrading (scale to zero), keep
doing that. On SQLite the check covers `admin migrate --force` by a newer binary
against the database of a running server. Details:
[storage.database.schema_floor_check_interval](CONFIGURATION.md#schema-floor-check-interval-storagedatabaseschema_floor_check_interval).

## 6zzzzzf. SQLite `storage.database.path` written as an absolute `file:` URI

Earlier releases read `storage.database.path: "file:/data/k.db"` as a path relative to the
config file's directory: the server created and used `<config dir>/file:/data/k.db`, not
`/data/k.db`. This release opens the file the URI names (`/data/k.db`), as SQLite does.

If such a deployment already holds data at the old place, the server and every admin command
now refuse to load the config and print both paths. Nothing is moved automatically. Either:

- **Move the data to the file the URI names.** Stop every server on this data, finish any
  interrupted `admin restore` first (`keyorix-server admin restore --recover` on the old
  release), then move `<config dir>/file:/data/k.db` together with its `-wal` and `-shm` files
  and the `.audit-highwater-witness` file in the same directory to `/data/`, and start the
  server. The witness must move with the database, or the next `admin restore` has no
  rollback mark to compare against.
- **Or keep the old place:** set `storage.database.path` to the plain path the error names
  (`<config dir>/file:/data/k.db`).

Deployments with a plain path, a relative `file:` URI, or no data at the old place are not
affected.

## 6zzzzzg. A read-only SQLite data directory exits 78

A server whose SQLite data directory (the directory of `storage.database.path`) it cannot write
now exits with status **78** (operator action required). It exited **1** before, with only
`attempt to write a readonly database (1544)`. The log line now names the directory and the fix:

    failed to initialize core service: failed to initialize storage: failed to connect to database: attempt to write a readonly database (1544): the SQLite data directory <datadir> cannot be written by the server; make it (and the database file in it) writable by the user that runs keyorix-server, or check for a read-only mount

and it is followed by the usual last line on stderr:

    keyorix-server: exit 78 (operator action required): the configuration or key material was refused; read the error above, fix it, then start the service again. Restarting without a fix will fail the same way.

What changes for you:

- The shipped systemd unit (`deploy/edge/keyorix-server.service`, `RestartPreventExitStatus=78`)
  stops after this refusal instead of retrying it every `RestartSec=30`. Retrying never helped:
  the directory has to be made writable first (`chown`/`chmod`, a read-write mount).
- A script or supervisor rule that tests for exit status 1 to detect this failure must test for 78
  instead. Matching the log text `cannot be written by the server` works.

Nothing changes on PostgreSQL. See [startup-refusals.md](operator/startup-refusals.md).

## 6zzzzzh. New compliance control `transport-certificate`: cleartext during the upgrade grace period shows as a deviation

The compliance control matrix (`GET /api/v1/compliance/controls`, `keyorix compliance controls`, the
Compliance page) gains one control, **Server transport certificate** (id `transport-certificate`,
area Cryptography). It judges the certificate the server itself presents, read from the live
certificate source, and it is separate from "Certificate expiry hygiene", which covers
certificate-typed secrets.

Every enabled TLS listener (HTTP and gRPC) is read on its own, because each can serve a different
certificate (under the legacy source, each listener's own `tls.cert_file`). The worst verdict wins
and the detail names the listener: a healthy HTTP certificate beside an expired gRPC one is a Gap,
and a listener whose certificate cannot be read ahead of a handshake (HTTP `auto_cert`) makes the
control Unknown, never Pass. The certificate is read on every request; the Compliance page reuses
its reading for up to a minute.

What you will see, by `server.certificates.source`:

| Source | Control |
|---|---|
| `private-ca`, `byo` | Pass with the algorithm and the expiry date; Gap when the certificate is expired or has under 7 days left, or when a name in `server.certificates.names` is not covered by its SANs. Between 7 and 30 days the control stays Pass and the detail says "renew soon". |
| `proxy` | Unknown, "TLS terminated at the proxy: the certificate is not observable by Keyorix". |
| `acme` | Unknown until the ACME source is served by this build. |
| not declared (legacy) | Pass or Gap on expiry; names are not checked because none are declared. Not configured when no listener serves TLS and every listener is on loopback. |

**Cleartext during the upgrade grace period.** A deployment upgraded from a release that allowed
cleartext on the network (see "Cleartext on the network is refused outside proxy mode") is still
allowed to start with a warning until it starts once without cleartext on the network, or reaches
release v0.100.0. While that is the case the control is a **Gap whose detail begins with
`DEVIATION (upgrade grace period, ends with release v0.100.0)`**, never a Pass, whatever the other
listener serves. The grace period ends with a release, not on a calendar date, so the detail names
the release. From release v0.100.0 such a start is refused, and a cleartext finding, if one is ever
reported, is a plain Gap with no grace wording.

**What to do:** nothing is required. To clear the deviation, turn TLS on (`server.certificates`), or
set `server.certificates.source: proxy` with `server.http.trusted_proxies` when a TLS-terminating
proxy is in front.

The crypto inventory (`GET /api/v1/compliance/crypto-inventory`, also as CBOM with `?format=cbom`)
lists the same certificates, one asset per enabled TLS listener (`tls.transport.http`,
`tls.transport.grpc`: algorithm, key size, not-after), for the `private-ca` and `byo` sources, in place of the per-listener entries read from `cert_file`, which
are not what those sources serve. It never contains a private key or a fingerprint.

## 6zzzzzi. minimum_cli_version is removed; the CLI reports version differences and never refuses

**Who is affected.** Every install whose config sets `minimum_cli_version`, and every
script that reads `minimum_cli_version` from `GET /api/v1/version` (ADR-108 Amendment 2).

**What changes.**

- `minimum_cli_version` is removed. A config file that still sets it, even to an empty
  string, fails to load with exit 78, naming the key:
  `"minimum_cli_version" was removed in 0.98.0 (the server no longer sets a CLI version
  floor; a defective CLI is answered by revoking its tokens): remove the
  "minimum_cli_version:" line`. Delete that line and start the server again.
- `GET /api/v1/version` now returns only `{"api_version": N}`.
- Every server response, error answers included, carries the REST API epoch in the
  `Keyorix-Api-Version` header (documented in `openapi.yaml`). A proxy in front of the
  server must pass it through; if it strips it, the CLI says once that the server does not
  report its API version.
- The CLI never refuses a command because of a version. When the server's epoch differs
  from the one it was built for, or the header is missing, it prints at most one line on
  stderr per run naming the side to update. Output on stdout and exit codes are unchanged.
  `keyorix status` and `keyorix doctor` show both versions.
- When the server has no route for a command, the CLI now says "the server does not know
  this command" and which side to update, instead of a bare "not found". The exit code is
  the same as before (5 for 404, 1 for 405).
- Every CLI request carries `User-Agent: keyorix-cli/<version>`. An administrator with
  `audit.read` sees it in a secret's access log (`GET /api/v1/secrets/{id}/access-log`);
  each user sees it in their own sessions list (`GET /api/v1/auth/sessions`).

**What to do instead of a version floor.** To stop a defective CLI build, revoke the
tokens it holds (`keyorix pat revoke <token-id>`, and `keyorix user revoke-sessions --id <user-id>`
to end a user's sessions) and have the users install a fixed build.

## 6zzzzzj. Licence: a clock set back behind the recorded time cannot revive an expired licence

- The server now records the latest time it has seen in `system_metadata`
  (`license_clock_high_water`), at start, 10 seconds later, every minute and on a graceful stop, on every replica (the
  `license_clock` background job). The recorded time also advances by the time the server
  has actually run, so holding a set-back clock does not stop it. No new table and no
  configuration key.
- A host clock more than 24 hours behind that recorded time judges the licence at the
  recorded time less 24 hours instead of at the host clock. A licence that is expired at
  that time stays expired, however far the clock was set back. A licence still in date at
  that time keeps granting, and the server logs `WARNING: License clock mark: this host's
  clock (...) is ... behind the latest time this deployment has recorded (...)`; the same
  warning is in the licence status reason. Correct the clock to clear it. The server always
  starts, and secrets access and features that need no licence are never affected.
- The first time is recorded after the server has run for an hour, on the first start after
  the upgrade as on a new install, so a wrong clock at first boot that is corrected within
  that hour leaves no trace. Nothing changes for a deployment whose clock is right. Replicas
  within 24 hours of each other do not affect each other.
- A forward clock step of more than an hour is recorded only after it held: for an hour
  when seen at start (a fast boot clock, or a downtime longer than an hour), for 24 hours
  when the clock jumped while the server was running. If a wrong future time was recorded anyway,
  correct the clock, stop every replica and run
  `keyorix-server admin license-clock-reset` (offline, audited). See
  [operator/licence-clock.md](operator/licence-clock.md).
- `keyorix license status`, `license install` and `bundle import` read no server state and
  still judge a licence by the host clock alone.

## 6zzzzzk. Licence grace capped at 90 days; clock before issue date degrades

- `license.grace_hours` applies at most `2160` (90 days). A larger value does not stop the server:
  it starts with `2160` and logs `WARNING: license.grace_hours is <n>; the maximum is 2160 (90 days):
  using 2160`. Lower it, or remove it to use the default `336` (14 days), to clear the warning.
  `keyorix license status --grace-hours` and `license install --grace-hours` apply at most 90 days
  as well.
- A host clock more than 24 hours before a licence's `issued_at` makes the licence `invalid`:
  commercial features are off until the clock is corrected; secrets access and the server are not
  affected. `keyorix license status` shows the reason with both dates. `keyorix license install`
  refuses the licence until the clock is right.
- A licence that grants features and carries no `deployment_id` keeps working, and its status note
  now says that it grants on any install that trusts its signing key. Ask for a licence bound to
  your `license.deployment_id`.

## 6zzzzzl. `PUT /api/v1/secrets/{id}/schedule` and `PUT /api/v1/secrets/{id}/tags` refuse a missing required member

The OpenAPI spec already declared `allowed_days`, `start_hour` and `end_hour` (schedule) and `tags` (tags) required and non-null, but the server read an absent or `null` member as a zero value. A schedule request without `start_hour` opened the access window at midnight, and a tags request without `tags` replaced the secret's tags with an empty list. Both now answer HTTP 400 with the member's name, before anything is stored.

An explicit `"start_hour": 0` and an explicit `"tags": []` are still valid (the first opens the window at midnight on purpose, the second clears the tags). `timezone` stays optional and defaults to `UTC`.

The Keyorix CLI (`keyorix secret set-schedule`, `keyorix secret tags --set ""`) and the web UI already send every member, so they are unaffected. A script or SDK call that omitted one of these members, or sent it as `null`, must now send it. For a script that cleared tags by sending `{}` or `{"tags": null}`, send `{"tags": []}`.

## 6zzzzzm. `admin validate` checks the schema; `verify-release --require-signature`

`keyorix-server admin validate` now runs the schema epoch and compatibility-floor check
the server runs at start, read-only. A database the server refuses to start on now makes
`admin validate` exit 1 with the server's message, where it used to print "All validations
passed!" and exit 0. A script that treated that exit code as "safe to start" now sees the
refusal first. When the database cannot be reached the command prints
`Schema epoch and compatibility floor: NOT CHECKED (<reason>)` and keeps exit code 0 (a
first install has no database yet); read that line, it is not a pass. See
[startup refusals](operator/startup-refusals.md#what-admin-validate-says-about-the-schema-before-you-start-the-server).

`keyorix verify-release` now ends an unsigned run with "Only checksums were verified" and
still exits 0. To make an unsigned release a failure in a script, add `--require-signature`
with `--trusted-root` and `--tag`: the exit code is then 0 only when the signature of
`checksums.txt` was verified, 1 when it is missing or bad, and 2 when `--trusted-root` is not
given. See [verifying releases](operator/verifying-releases.md#requiring-the-signature).

## 6zzzzzn. ACME certificates are served (`server.certificates.source: acme`, schema epoch 12, DEK rotation protocol 4)

**What changes.** With `server.certificates.source: acme` the single-binary server obtains and
renews its own certificate from an ACME CA (ADR-126 §2.6): Let's Encrypt when
`server.certificates.acme.directory_url` is empty, or an internal ACME CA such as step-ca. Both
listeners serve it (one identity; gRPC with TLS serves the same certificate). For Docker the
documented path stays Caddy (the `tls` profile). Configs without the block, or with another
source, are unchanged.

- **Names.** The certificate covers exactly `server.certificates.names`: DNS names with a domain.
  An IP address, `localhost` or a single-label name is refused at start, and so is a legacy
  `server.http.tls.domains` entry that is not in `names`. `server.http.tls.auto_cert` must be off
  (source acme replaces it).
- **Challenge.** With `server.http.port: 443` the CA validates TLS-ALPN-01 on the HTTPS listener.
  On any other port the server binds an HTTP-01 helper on port 80 of `server.http.host`; it
  answers only `/.well-known/acme-challenge/` and redirects the rest to HTTPS. If it cannot bind
  port 80 the server refuses to start and says how to fix it. The start-up log names the active
  challenge.
- **Account binding.** For a CA that requires external account binding, set
  `KEYORIX_ACME_EAB_KEY_ID` and `KEYORIX_ACME_EAB_HMAC_KEY` (or their `_FILE` forms), or
  `server.certificates.acme.eab_key_id_file` and `eab_hmac_key_file`, never half in each place.
  The HMAC key file must be 0600 or 0400 and owned by the server user. Neither value is logged.
- **Air-gapped build.** An empty `directory_url` (Let's Encrypt) and the public ACME CAs (Let's
  Encrypt, ZeroSSL, Google Trust Services, Buypass, SSL.com, DigiCert, Sectigo) are refused at
  start; an internal `directory_url` is accepted. The internal CA's root must be trusted by the
  host's system store, because the server checks the directory's TLS certificate against it.
- **Failure behaviour.** The server never serves a self-signed certificate in place of the ACME
  one. Until the first certificate is obtained, HTTPS handshakes for the name fail, and the log
  says why on every retry (1 minute, backing off to 30). A failed renewal keeps the cached
  certificate (renewal starts a third of the certificate's lifetime before expiry, at most 30
  days: 30 days for a 90-day certificate, 8 hours for step-ca's default 24-hour one), and the log
  reports `RENEWAL OVERDUE` every hour until it succeeds. Each obtained certificate writes a `tls.acme_certificate_obtained`
  audit record (domain, notAfter, directory host) before it is stored or served.
- **Replicas.** The ACME account and certificates are kept in the database (new `acme_cache`
  table), encrypted under the DEK, so every replica serves the one certificate. Replicas take
  turns: one orders or renews and the others wait for its result, serving the still-valid cached
  certificate meanwhile (a replica started during another's renewal serves it at once). Source
  acme therefore needs encryption enabled.
- **`admin init`** answers "From the internet at a public domain" (option 3, or
  `--certificates acme --name <domain> [--acme-email] [--acme-directory-url]`) with this source,
  bound to `0.0.0.0:443`. **`admin tls status`** shows the directory host, the challenge and each
  certificate's expiry.

**Schema epoch 12.** The `acme_cache` table is additive. The compatibility floor stays at 3, so an
epoch-11 binary still starts against the database. It ignores the table and does not serve
source acme.

**DEK rotation protocol 4.** `admin encryption rotate` now also re-encrypts `acme_cache`. A
database served by this release records protocol 4, so an older admin binary (protocol 3) refuses
to rotate it rather than wiping the key the ACME entries are sealed under. Rotate with an admin
binary at least as new as the servers.

**Example: `demo.keyorix.com` on the public internet.** Point the DNS record of the domain at the
host and open port 443 to the internet. Then:

```
keyorix-server admin init --certificates acme --name demo.keyorix.com --acme-email ops@keyorix.com
sudo setcap cap_net_bind_service=+ep "$(command -v keyorix-server)"   # or run it as a service allowed to bind 443
keyorix-server
keyorix-server admin tls status
```

The written config contains:

```yaml
server:
  certificates:
    source: acme
    names:
      - "demo.keyorix.com"
    acme:
      email: "ops@keyorix.com"
  http:
    host: "0.0.0.0"
    port: "443"
```

To try it without Let's Encrypt's production rate limits, set
`directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory"` first; browsers do not
trust staging certificates. Switching `directory_url` back to production obtains a new
certificate: cache entries are kept per directory.

## 6zzzzzo. Audit trail deployment binding: v3 formats (dormant)

This release teaches the server and `keyorix-server admin verify-audit` the deployment-bound (v3) forms of
the audit checkpoint signature, the high-water mark, the retention anchor, the verification state row
and the exported anchor (`deployment_id`), for #5291: two deployments that share key files (a copied
KEK, an archive restored on a second host) could authenticate each other's checkpoints and anchors.

The format is dormant until a later release mints a deployment id (DEPLOYBIND-2). Until then nothing
writes a v3 artifact, every existing checkpoint, anchor and state row verifies exactly as before, and
no operator action is needed. What changes now:

- `verify-audit` adds a not_proven line: the audit trail is not bound to a deployment, so the
  checkpoints and anchors of another deployment that shares these key files would authenticate.
- `verify-audit --deployment-id <id>` pins the expected deployment. Given for a trail that is not bound
  (every trail today), the verdict is BROKEN; do not pass it until your deployment has an id.
- Once an id is minted, a trail that carries the binding marker reads BROKEN for any checkpoint,
  high-water mark, state row or anchor of another deployment, or one from before the binding put back.
  Anchors exported before the binding (no `deployment_id`) are still cross-checked, with a warning.

## 6zzzzzp. The server refuses to start with encryption off

**What changes.** `keyorix-server` no longer starts with `storage.encryption.enabled: false`,
or with no `storage.encryption.enabled` at all (false is its default), unless the config also
sets `storage.encryption.insecure_disable_encryption_at_rest: true`. Before, it started with
one start-up warning (`Encryption is disabled`) and stored secret values, dynamic-secret
admin DSNs, dynamic-secret lease credentials and notification channel URLs in clear
(REDTEAM D-6).

**What you see.** Exit status 78, and on stderr:

```
encryption at rest: storage.encryption.enabled is false or not set: the database would store secret values, dynamic-secret admin DSNs, dynamic-secret lease credentials and notification channel URLs in clear ...
```

`keyorix-server admin diagnose --config <path>` reports the same as
`[FAIL] encryption at rest`.

**Who is affected.** Only installs that run with encryption off. A config written by
`keyorix-server admin init`, the Helm chart, and the shipped Docker and dev configs all set
`enabled: true` and are not affected. Check yours with
`grep -A3 'encryption:' keyorix.yaml`.

**What to do.**

- **An existing install whose database was created with encryption off:** add the key and
  start again; nothing else changes.

  ```yaml
  storage:
    encryption:
      enabled: false
      insecure_disable_encryption_at_rest: true
  ```

  Do **not** switch such an install to `enabled: true`. There is no in-place conversion:
  secret versions written in clear are refused as unreadable once encryption is on
  (`secret version <id> is not encrypted; encryption is enabled`). To move to encryption, set
  up a new install with `enabled: true` and `keyorix-server admin encryption init`, then
  create the secrets in it again.
- **A development or test setup:** add the key, or turn encryption on (`enabled: true`, then
  `keyorix-server admin encryption init`).
- **A config that already sets `enabled: true`:** nothing to do.

With the key set, the server still logs
`WARNING: storage.encryption.insecure_disable_encryption_at_rest is in effect` at every start
and records it in the audited security posture, as before.

## 6zzzzzq. Environment purge removes the environment's grants, configs and leases; revoked leases lose their stored credential

**What changes.**

- **Environment delete.** Deleting an environment revokes the `active` dynamic-secret leases of
  its configs against their target databases right after the delete, and writes one
  `dynamic_secret.environment_cascade_revoke` audit event. A lease whose target drop fails stays
  `revoke_failed`, and the expired-lease sweep retries it. The configs are not disabled.
- **Environment purge.** When the retention run purges an environment that was deleted on its
  own, it now also deletes the role grants scoped to it (users, groups, machine identities, the
  legacy grants with no project included), its dynamic-secret configs, the leases of the
  environment or of those configs, and its rotation policies, in one transaction. Access-review
  items keep naming the environment. An environment is held back while any of its leases is
  `active` or `revoke_failed`, or while any secret or folder still names it; a later run takes it
  once they are gone. The retention run now purges secrets before environments.
- **Upgrade step.** At start the migration empties `credential_enc` and `credential_meta` of every
  lease whose status is `revoked`. Nothing reads them; earlier versions kept the issued password
  there, and backups and key sweeps carried it.

**What to do.** Nothing. The upgrade step is safe during a rolling upgrade: it touches only
revoked leases, which no version reads. A lease that a node still on the older version revokes
during the rollout keeps its credential until an upgraded node starts again. Restart one
upgraded node after the rollout to clear those too.

**Rows left by earlier environment purges.** Earlier versions deleted only the environment row,
so a server that has purged an environment still holds its grants, configs, leases and rotation
policies, and restore refuses its backups. Every environment purge now also deletes the rows that
name an environment id with no environment row, so the first retention run after the upgrade
cleans them. A lease that is still `active` or `revoke_failed`, and the config it names, are kept
until the expired-lease sweep revokes the lease; the next run takes both.

**Backups.** A backup taken after an environment purge now restores. A backup taken before the
upgrade, on a server that had already purged an environment, is still refused by restore's
dangling-reference check: take a new backup after the first retention run on the new version.

## 6zzzzzr. Admin force-logout ends MFA step-up grants; a step-up needs its session live

Two behaviour changes, both under ADR-135 D3:

- `POST /api/v1/users/{id}/revoke-sessions` (admin force-logout) now also deletes every MFA
  step-up grant of the user, the restricted-secret read grant and the re-authentication grant.
  Before, the grants survived for the rest of their window (15 minutes by default) and a
  personal access token of the user could still read restricted secrets. After a force-logout
  the user, or a token of the user, needs a new step-up before the next restricted read. If the
  grant delete fails, the sessions are kept and the request answers 500; retry it. The
  `account.sessions_revoked` audit description now ends with "their step-up grants were ended".
- A step-up with a recovery code presented through a session (`POST /api/v1/auth/mfa/stepup`)
  is refused when that session was logged out or force-logged-out while the code was being
  checked. A TOTP code or a passkey presented this way was already refused (the session stamp
  failed). The client sees the same answer as for a wrong code, the attempt counts toward the
  step-up lockout like one, the recovery code is spent, and the denial is audited as
  `mfa.error` with the cause in the server log. Step-ups by a personal access token or API key
  carry no session and are unchanged.

No configuration is involved and nothing has to be done on upgrade. Scripts that read the
`account.sessions_revoked` description verbatim need the new wording.

## 6zzzzzs. Schema epoch 18: machine tokens record the user who issued them, and an offboarding view lists what a principal issued

**Who is affected.** Every install, at the schema level. Administrators who
offboard users or retire machine identities get a new read-only view.

**What changes.**

- The upgrade adds one nullable column, `issued_by_user_id`, to the machine-token
  table (`machine_identity_credentials`), and indexes it. It also adds an index on
  the lease table's existing `issued_by_user_id` column.
- The schema epoch moves to 18. The compatibility floor stays at 16, so a binary
  of the previous release still starts against an upgraded database. That binary
  ignores the new column, and the tokens it issues record no issuer.
- **There is no backfill.** Machine tokens issued before the upgrade have no
  recorded issuer, and neither do leases issued before schema epoch 17. The new
  view attributes such items to nobody and never lists them. They stay revocable
  through the existing routes.
- `GET /api/v1/users/{id}/issued-credentials` (optional `?project_id=`),
  `GET /api/v1/projects/{id}/members/{userId}/issued-credentials` and
  `GET /api/v1/projects/{id}/machine-identities/{machineId}/issued-credentials`
  list the live leases and the unrevoked, unexpired machine tokens a principal
  issued. Each item names the existing route that revokes it. An item is listed
  only if the caller could already see it through the existing routes.
- Suspending, deleting or removing a user from a project still revokes none of
  these items automatically.

**What to do.** Nothing at upgrade time. Add the view to your leaver process; see
[docs/operator/offboarding.md](operator/offboarding.md). For items created
before the upgrade, use the per-config lease list, the per-machine token list and
the audit log, as described there.

## 6zzzzzt. A machine token issued without a lifetime expires after 90 days

**What changes.** `POST /api/v1/projects/{id}/machine-identities/{mid}/tokens` (and the gRPC
`IssueMachineToken`, `keyorix machine token issue`, and the web form) with no lifetime, or
`expires_in_days: 0`, now issues a token that expires **90 days** after issuance. Before, it
issued a token that never expired (ADR-030, Amendment 2026-12-24).

- **A token that never expires** must be asked for: JSON `"never_expires": true`, gRPC
  `never_expires = true`, CLI `--never-expires`, or "Never expires" in the web form's lifetime
  select.
- **`never_expires` with `expires_in_days` > 0** is refused with 400 (gRPC `InvalidArgument`); the
  CLI refuses `--never-expires --expires-in-days N` before sending anything.
- **Tokens already issued do not change.** A never-expiring token issued before the upgrade stays
  never-expiring until it is rotated or revoked.

**What to do.** Automation that issues machine tokens and relies on them never expiring must send
`never_expires: true` (or `--never-expires`), or better, rotate before the expiry the answer
returns in `expires_at`. To find existing never-expiring tokens, list a machine's tokens: the
ones without `expires_at` never expire.

## 6zzzzzu. AWS connections in FIPS mode now offer the hybrid post-quantum key exchange

**What changes.** Only when Keyorix runs with Go's FIPS 140-3 mode on (`GODEBUG=fips140=on` or
`fips140=only`): connections to AWS (Secrets Manager, IAM, KMS, STS, S3 and the credential
endpoints) now offer X25519MLKEM768 first, as every other outbound connection already did, instead of
only P-256, P-384 and P-521. All of these groups are FIPS-approved; plain X25519 is still not offered.
Without FIPS mode nothing changes.

**Who should check.** Deployments in FIPS mode that send AWS traffic through a TLS-inspecting proxy or
firewall which rejects ML-KEM key shares. Such a device would already break every other outbound
connection; if it does, the connection fails at the handshake. See docs/post-quantum-transport.md.

## 6zzzzzv. `admin validate --posture` warns about the Azure Key Vault KEK wrap

**What changes.** With encryption on and `azure-kms` as the key provider or one of its fallbacks,
`keyorix-server admin validate --posture` prints one more line under
`WARN (not counted toward the exit code)`, saying the KEK is wrapped with RSA-OAEP-256 and is not
quantum-resistant. Deviations, informational lines and the exit code are unchanged. Other key
providers print nothing new.

**Who should check.** Scripts that compare the posture output line by line. To remove the warning,
use a key provider with a symmetric wrap (`aws-kms`, `gcp-kms`, `tpm`, `password`, `shamir`);
support for an Azure Managed HSM symmetric key is deferred (ADR-143).

## 6zzzzzw. Encrypted secret exports print a not-quantum-resistant note; the inventory lists them

**What changes.** `keyorix secret export --format encrypted-json` (also selected by `--encrypt-for`)
prints one more line on stderr:

    NOTE: this encrypted export protects its key with RSA only and is not quantum-resistant: ...

Standard output, the file and the exit code are unchanged. The crypto inventory and its CBOM gain one
always-present asset, `secret-export` (class `export-encryption`, RSA-OAEP-256), scored
quantum-vulnerable, so `summary.total` and `summary.quantum_vulnerable` each grow by one.

**Who should check.** Scripts that treat any stderr output of `secret export` as a failure, and
dashboards or alerts keyed to the inventory's asset or quantum-vulnerable counts.

## 6zzzzzx. `admin restore` ends archived credentials and refuses a BROKEN archive before install

**What changes.**

- **Credentials.** After a restore every user signs in again (TOTP and WebAuthn enrolments
  stay), and every personal access token, machine credential and service-account token the
  archive carried is revoked. Unused MFA recovery codes are marked used and unused setup links
  expire. Dynamic-secret leases are not touched. `--keep-credentials` restores them as
  archived (for a move from SQLite to PostgreSQL, say) and records
  `admin.restore_credentials_kept`.
- **Audit chain.** The archive's chain is verified before install. BROKEN is refused (exit 1,
  nothing installed, the target left as it was); before, the archive was installed and the
  command exited 1 afterwards. The line reads `verify-audit on the restored database:
  <VERDICT> -- checked before install`.
- **No checkpoint key.** A restore that cannot derive the audit-checkpoint key is refused.
  `--forensic-keyless-verify` restores with a keyless check and records
  `admin.restore_forensic_keyless_verify`.
- **`--recover`** after a crash no longer re-runs the verification (it ran before install). A
  journal left by an older binary still gets the after-install check.

**What to do.** Plan to reissue machine credentials and tokens after a disaster-recovery
restore, or pass `--keep-credentials` when the move must keep them. Scripts that grepped
`do not trust this restore` should grep `refusing to restore: the archive's audit chain is
BROKEN` instead. See [restore-failure-modes.md](operator/restore-failure-modes.md).

## 6zzzzzy. SCIM manages only the groups it created

SCIM group endpoints (`/scim/v2/Groups`) now act only on groups that the SCIM create path (`POST /scim/v2/Groups`) made. Every other group is native. A SCIM token gets `404` on any native group, exactly as for an id that does not exist, and `GET /scim/v2/Groups` does not list native groups. This applies to reads, rename (`PUT`/`PATCH`), member changes and `DELETE`. Before this change, a SCIM token could rename or delete any group and read its name (#5370, #5363).

**Every existing group becomes native.** The upgrade adds `groups.scim_managed` (default `false`) and backfills nothing. It does not guess from the audit log, because rows there can be missing. That includes groups your IdP created before the upgrade. Restoring a backup taken before this release has the same effect: every group in it is native. After the upgrade, the IdP gets `404` when it updates one of those groups. If it then tries to re-create the group, it gets `409` because the name is taken. Nothing is renamed or deleted in either case.

**Adopting a group the IdP should manage.** Decide which groups the IdP owns. To find candidates, look for groups that have a `scim.group_provisioned` audit event:

```sql
SELECT id, event_time, description FROM audit_events
WHERE event_type = 'scim.group_provisioned' ORDER BY event_time;
```

A row there is a hint, not proof: the group may since have been taken over by hand. With the server stopped, mark each adopted group:

```sql
UPDATE groups SET scim_managed = true WHERE id = <group id>;
```

Then restart the server. On the next sync the IdP manages that group again: its name, members that SCIM provisioned, and deletion. Members added natively are still never touched by SCIM. Adopting a group gives the IdP the power to rename and delete it, so adopt only groups the IdP should own. To hand a group back, set `scim_managed = false` the same way.

**Schema epoch 14.** One defaulted column is added (`groups.scim_managed`). A rolling upgrade is safe, but until every replica runs this release, older replicas still let SCIM act on native groups, and groups they create through SCIM are native.

## 6zzzzzz. SSO account binding: the SSO subject is the identity (schema epoch 19)

**What changed.** An account now records the SSO identity that owns it, the provider and
the subject (new columns `users.sso_provider` and `users.sso_subject`, schema epoch 19).
An SSO login finds its account by that owner first. A verified email (OIDC
`email_verified: true`, SAML `insecure_trust_saml_asserted_email`) is used **once**: to
bind an account that has no SSO owner yet, a local account or one SCIM provisioned. After
that only the bound provider and subject enter the account.

Before, two cases let a different identity in:

- an account SCIM provisioned (its `externalId` is the IdP's, not `sso:...`) was never
  bound, so every trusted provider that asserted its address signed in to it;
- an account bound to one subject was entered by another subject of the same provider that
  asserted the same address.

Both are now refused. The browser gets the same text as an unknown identity ("no Keyorix
account matches this SSO identity"), so the refusal does not reveal that the account
exists. The audit log gets an `auth.sso_bound_elsewhere_refused` row (failed), and the
server log a line naming the account id, the provider and the reason, never the address
or the subject:

```
SECURITY: SSO login via provider <name> refused for existing user <id>: the account is bound to another SSO provider; an administrator unlink (POST /api/v1/users/<id>/unlink-sso) is required before another identity can bind it
```

The SCIM `externalId` is kept: binding a SCIM account writes only the owner columns, so SCIM
goes on managing it. Accounts bound before this release (their `external_id` is
`sso:<provider>:<subject>`) are read as bound to that identity; nothing is backfilled.

**Unlink.** An administrator removes an account's SSO owner with

```
curl -X POST -H "Authorization: Bearer $TOKEN" https://keyorix.example.com/api/v1/users/<id>/unlink-sso
```

It needs `users.write` and the admin-rank ceiling (an administrator cannot unlink an account
that holds a role above their own), writes an `auth.sso_unlinked` row with the administrator
as actor, and answers `409` when the account has no SSO owner. The next SSO login with the
account's verified email binds it again. Unlink does not end the account's sessions; suspend
the account as well if the old identity must lose access now. An account whose `external_id`
is in the `sso:` scheme (every account bound by SSO and every JIT-created account) keeps a
placeholder `sso::unlinked:<id>` there: it stays SSO-managed, with no local-password sign-in
and no administrator password reissue, until an SSO login binds it again. Unlink never turns
an account into a local one.

**An IdP migration that changes subjects needs an unlink.** When you move to a new IdP, or
the IdP reissues subjects (a new tenant, a NameID format change), every bound account is
bound to the old subject, and the new one is refused. Unlink each affected account before
its users sign in through the new provider (`GET /api/v1/users` lists them; the owner is
not in the list output, so unlink every SSO user of the old provider).

**SCIM accounts with an administrator-tier role are not bound by email.** The
administrator rule of the earlier release (an IdP may not take over an account that holds
an administrator-tier role through an email match) now covers SCIM-provisioned accounts
too, because signing a SCIM account in by email is now a binding. A SCIM-provisioned
administrator who signed in through SSO before this release has no SSO owner recorded,
so their next SSO login is refused with an `auth.sso_link_admin_refused` row. To let such an
administrator sign in by SSO, either remove the administrator-tier role, let them sign in
once (this binds the account), and grant the role again; or give them a separate,
non-administrator SSO account and keep the administrator account for administration.

**Unverified email on new accounts (`insecure_idp_administers_email`).** An account
`auto_provision` creates from an assertion whose email is not verified (an OIDC id_token
without `email_verified`, or any SAML assertion from a provider without
`insecure_trust_saml_asserted_email`) now gets no email of record, so it can no longer hold
another person's address. Before, it stored the asserted address. If your IdP sends no
`email_verified` claim but users cannot change their own address there, set
`sso.providers[].insecure_idp_administers_email: true` for that provider to keep the old
behaviour (see the `sso` section of `docs/CONFIGURATION.md`).
Accounts created before the upgrade keep their address.

**Rolling upgrade and downgrade.** The compatibility floor stays 16: an epoch-16, 17 or 18 replica
ignores the new columns and applies the old rule for as long as it runs, so the new rule
holds once every replica runs this release. A downgrade to epoch 16 or 17 keeps working; accounts
bound while on epoch 19 then behave as before (a SCIM account bound only in the new columns
is again unbound for the older binary).

## 6zzzzzza. Passkeys: the origin must match a configured `rp_origins` entry exactly

**What changed.** Every passkey ceremony (registration, second-factor login, step-up
re-authentication, passwordless login) now accepts the origin in the browser's client data
only when it is exactly one of `webauthn.rp_origins`, as WebAuthn asks (§7.1 step 9, §7.2
step 13). Only the ASCII letters of scheme and host compare without case. A ceremony whose
origin differs in any other way (a path, user info, a query or fragment, a trailing dot, an
explicit default port such as `:443`, another port or scheme, a non-ASCII character) is
refused like any failed ceremony: the same answer to the browser, a `webauthn.failed` audit
row, no passkey written and no session created. A browser never sends any of these forms for
a page it shows, so passkey users are not affected.

**Configured origins are normalised at start.** Each `rp_origins` entry is brought into the
form a browser sends: scheme and host lower-cased, one trailing `/` removed, the default port
(`:443` for https, `:80` for http) removed, an IPv6 host written in its short form. So
`https://Keyorix.Example.com/` and `https://keyorix.example.com:443` keep working as
`https://keyorix.example.com`.

**A value that is not an origin now refuses start.** An `rp_origins` entry with a path
(`https://keyorix.example.com/app`), user info, a query or fragment, a trailing dot in the
host, a non-ASCII character (write an internationalised name in its `xn--` form), an empty or
out-of-range port, or a scheme other than http or https stops the server at start with:

```
failed to init WebAuthn: webauthn rp_origin "https://keyorix.example.com/app" is not an origin: must hold only scheme://host[:port], found "/app" after the host (expected scheme://host[:port], e.g. https://app.example.com)
```

Before the upgrade, check the list and remove any path from it: an origin is only
`scheme://host[:port]`, also when Keyorix is served under a path prefix.

## 7. Rollback

The step-by-step version, with the commands verified on v0.96.1 → v0.96.3 (Docker
Compose, SQLite and PostgreSQL), is [operator/upgrade-rollback.md](operator/upgrade-rollback.md).

**The way back is a restore, and only a restore.** After an upgrade from v0.97.0 the old
binary does not start on the new database, and nothing lowers the floor that stops it. Going
back means restoring a backup taken **before** the upgrade, with the old binary, into an empty
target. Everything written after that backup is lost. Take the backup first (§1).

A server refuses to start when the database records a compatibility floor above its own
schema epoch (ADR-101). Which rollback is possible depends on the floor:

- **Same floor (e.g. within v0.96.x, all epoch 2): put the old binary or image back.**
  Stop the new version, put back the old binary (or set the Compose pins back), and
  start. Data written on the new version is kept. Checked for v0.96.3 → v0.96.1: the old
  release read and wrote the upgraded data, and `admin verify-audit` stayed VALID with
  both binaries.
- **Floor raised: restore the backup.**
  - v0.96.x → v0.97.0 (floor 3, §6q): the old binary refuses with `database declares a
    minimum compatible schema epoch of 3 (database schema epoch 10)`.
  - v0.97.0 → the next release (today `main`, schema epoch 23, floor 16;
    `minCompatibleSchemaEpoch` in `internal/storage/factory_schema_epoch.go`): the floor was
    raised to 15 by audit hash version 3 (§6zzo) and to 16 by the audit segment restart
    (§6zzp), so v0.97.0
    (epoch 10) refuses with `database declares a minimum compatible schema epoch of 16`
    (the number is the floor the database records). A v0.97.0 binary also refuses the
    DEK rotation protocol the newer release records (5 today, v0.97.0 implements 2) with
    every flag combination, so a restore **in place** with `--overwrite-existing
    --replace-existing-data --allow-rollback` is refused as well: restore into an empty
    target.
  - A database written by a binary with a newer epoch but without a recorded floor is
    refused with `database schema epoch N is newer than this binary's schema epoch M`
    (ADR-097).

**Before you roll back.** Work through this list first. Each line is a way a rollback goes
wrong that the binaries do not stop.

- [ ] Every server and replica of the new release is stopped (a running server re-reads the
  floor, §6zzzzze, but stops only when the floor is above its own epoch; the floor of the
  release you are rolling back from is not, so nothing stops it from writing to the
  database you are about to replace).
- [ ] You have the backup taken **before** the upgrade, **with the old binary**, its
  `sha256sum`, the configuration file it was taken with, the master passphrase that was
  current when it was taken (§1a step 2) and the old binary itself with its `checksums.txt`.
  An air-gapped host cannot fetch the old binary again: [AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md).
- [ ] You accept that everything written after that backup is gone: secrets, users and
  audit events, and **revocations too**. A token, session or grant revoked after the backup
  is active again, so list what was revoked (the audit trail of the database you are
  replacing shows it) and revoke it again after the restore.
- [ ] No pending administrator MFA reset: cancel it, or make sure the user enrolled again,
  before the old binary sees it (see "Administrator MFA reset: before a downgrade").
- [ ] The upgraded database and key files are kept aside, not deleted, until the rolled-back
  install is confirmed.
- [ ] The configuration for the old binary: remove every key that is new in the newer
  release (the old binary refuses a file with an unknown key and names it). Check the two
  security defaults that disappear on the way back: a file without a `ratelimit` block gets
  the per-principal rate limiter on the newer release and none on v0.97.0, and a file
  without `session.absolute_ttl` gets a 12 hour session ceiling there and none on v0.97.0
  (§6zzq, §6zzr).
  Add both to the file by hand. A file written by `admin init` already names them. (Read
  from the code difference between v0.97.0 and `main`; not measured on a running v0.97.0.)

**Do not run ANY old-binary command against the upgraded database.** Putting the old
server back is refused, but three admin commands of the old binary are not, and each
misleads:

- `admin backup` **exits 0 and writes an incomplete archive** (it lacks every table the
  newer release added: on the drill database 80 tables against 82 from the newer binary; the binary of the
  newer release refuses to back up such a database, §6zzm).
  It prints `Backup written to ...` and, as a side note, `could not record this action to
  the audit chain (database not usable ...)`; both are easy to read as success. Do not take "one more backup" with the old binary in a failed
  upgrade; a binary of the newer release refuses a database newer than itself, an old one
  does not, and nothing in the database can add that check to a released binary. The
  archive that counts is the one from before the upgrade.
- `admin verify-audit` **reports BROKEN ("row was changed after it was written") on a
  healthy database** and exits 1 (on the drill database: `event #44's recorded entry_hash
  does not match the row's contents`, the first event the newer release wrote): the old
  verifier cannot read the audit hash version the newer release writes. The verifier of the newer release reports VALID on the same data. The
  same goes for an older `keyorix-auditverify`.
- `admin validate` exits 0 and reports nothing, although the server refuses to start. An
  exit 0 from `validate` does not mean the old binary can run on that database; the
  refusal shows when the server starts. Read the server's last line, not its first: the old
  server prints `Startup validation passed` and `HTTP server will bind ...` and only then
  fails with `failed to initialize core service: ... minimum compatible schema epoch of 16`
  (exit 1, nothing migrated).

Run the old binary only on the empty target of step 4 below. Never run a key operation
(`rotate`, `rotate-kek`, `migrate-provider`) with it either (step 8).

**The rollback, step by step.** Reproduced with a v0.97.0 binary built from its tag and
`main` by `scripts/drills/upgrade.sh` on SQLite and on PostgreSQL (2026-12-26, both
passed; the old-binary behaviours above were measured on the SQLite database that run
leaves behind, not on PostgreSQL).

1. Before the upgrade, with every server stopped: take the backup **with the old binary**
   (`keyorix-server admin backup --output pre-upgrade.tar.gz`) and keep it with the items
   of the checklist above.
2. Upgrade. If it has to be undone: **stop every server and replica of the new release.**
3. Run no old-binary command against the upgraded database (above).
4. Prepare an empty target. SQLite: move the upgraded database file and the key files
   aside and use an empty data directory with the same configuration (same key paths).
   PostgreSQL: a new empty database, or empty the schema (`DROP SCHEMA public CASCADE;
   CREATE SCHEMA public;`; drop and recreate the database where the role does not own
   `public`). Restoring over the upgraded data in place is refused even with
   `--overwrite-existing --replace-existing-data --allow-rollback`.
5. Restore with the old binary: `keyorix-server admin restore --input pre-upgrade.tar.gz`
   (into the empty target of step 4; add `--overwrite-existing` where the key files
   already exist, and see the notes below). It must exit 0.
6. `keyorix-server admin verify-audit` with the old binary must print VALID.
7. Fix the configuration (checklist above), then start the old server. Everything written
   after the backup is gone.
8. Do not run key operations (`rotate`, `rotate-kek`, `migrate-provider`) on the
   rolled-back binary: it does not maintain the key-set manifest (section 6za), and the
   next upgrade would refuse the keys it wrote.

Notes on step 5, per backend:

- Restore with the old binary, the version the backup came from. `admin restore` refuses
  an archive whose schema epoch is newer than its own, before it writes anything. A
  backup taken on the older release restores into the newer one too: the restore migrates
  in the same command, and the result is the newer schema, which the old binary then
  refuses.
- **SQLite:** restoring over the upgraded install on the same host may need
  `--allow-rollback`. Without it, restore refuses with `refusing to restore: this
   backup's audit trail (N event(s)) is M event(s) BEHIND this host's own last known
   state (K event(s)) -- restoring it would silently un-revoke any user/credential
   access revoked since this backup was taken. Pass --allow-rollback if this is a
   genuine disaster-recovery restore of an intentionally older backup`. That refusal is
   the intended rollback protection: the restore un-revokes anything revoked after the
   backup. With the flag it prints a loud warning and records the override to the audit
   trail. The refusal compares the archive with the host's audit high-water witness
   (`.audit-highwater-witness`, next to the database) and with the audit events the
   target database itself holds. The witness advances only when a signed checkpoint is
   certified (the scheduler's first tick is 24 hours after a start by default, and
   `keyorix audit checkpoint` forces one), so right after an upgrade, with no
   checkpoint since the backup, the refusal may not appear and `--allow-rollback` is
   not needed; after `keyorix audit checkpoint` it does appear.
  `--overwrite-existing` moves the existing database and key files aside
  (`*.pre-restore-<timestamp>`); add `--allow-rollback` only if the refusal appears, and
  leave `.audit-highwater-witness` where it is.
- **PostgreSQL:** the server does not maintain an audit high-water witness there (it
  wires it for SQLite only, `server/wire_audit.go`;
  [known-limitations.md](operator/known-limitations.md),
  [#5016](https://github.com/keyorixhq/keyorix/issues/5016)), but `admin restore` is not
  without rollback references. It compares the archive with three things: the audit events
  the destination database itself holds; the witness file `.audit-highwater-witness` in the
  directory of the first key file, which an earlier restore on this host left there; and
  the newest anchor in `audit.anchor_publication.dir` (read whether or not `--anchor-dir`
  is given) and in every `--anchor-dir`. An archive behind any of them is refused, and the
  refusal asks for `--allow-rollback`. Into a new empty database, on a host that has no
  earlier restore witness and no anchor directory, none of the three exists and the flag
  is not asked for. So do not add the flag in advance, and do not refuse it when the
  restore asks for it: it is the intended protection, and the flag un-revokes whatever was
  revoked after the backup. After a restore that needed it against an anchor directory,
  (§6zzn) run `admin audit accept-loss --first-broken-id <the anchor's head id>` before any server
  writes new audit rows.
- **PostgreSQL, the target:** empty the database first (step 4), then restore with
  `--overwrite-existing` (the key files exist, so the flag is needed).
  `--overwrite-existing` does not empty a PostgreSQL database: over existing rows the
  restore fails on a duplicate key *after* it has already replaced the key files
  (SELF_HOSTING.md §5). These are the v0.96.x binary's flags. With a v0.97.0 binary, a
  restore over a database that holds data needs `--replace-existing-data` as well
  (`--overwrite-existing` alone is refused with `the restore target database holds data
  (tables with rows: ...) -- restore refuses to replace it with --overwrite-existing
  alone`), and a v0.97.0 binary is refused outright when the target's servers recorded a
  newer DEK rotation protocol than it implements (§6zs, §6zzj): this is why step 4 asks for
  an empty target.

## 8. See also

- `docs/SELF_HOSTING.md` §4 (master password / KEK), §5 (backup and
  restore), §6 (upgrades), §9 (troubleshooting).
- `docs/operator/startup-refusals.md` for what each start-up refusal means after an
  upgrade or rollback (schema epoch newer than the binary, compatibility floor,
  key files, restore rollback protection) and which fixes are safe in place.
- `docs/AIRGAP_RUNBOOK.md` for the air-gapped-specific backup/restore
  procedure.
- `docs/rolling-upgrade-columns.md` for why a column added by one release does
  not break the previous release's replicas during a rolling upgrade.
- `CHANGELOG.md` and the GitHub release notes for the full list of changes
  in this release.
- `design-b3-backup-v2.md` for the full backup-v2 design (§3 format, §5
  manifest signing, §6.3 rollback protection, §7 streaming).
