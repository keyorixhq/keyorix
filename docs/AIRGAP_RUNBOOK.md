# Air-gap backup / disaster-recovery runbook

For an operator running `keyorix-server` on a single machine with **no internet
access** (ADR-108 §B3): how to take a backup, verify it, move it off-host, and
restore it — either as a routine drill or a real disaster-recovery event.
Everything here uses only `keyorix-server admin <command>` (never a network
call, never a running listener — see `keyorix-server admin --help`) and the
audit hash chain (ADR-029). Nothing in this runbook requires — or should ever
require — reaching out to the internet.

## Getting the binaries onto the host

Every release carries the air-gapped server build as `keyorix-server-airgap_linux_amd64`
(and `_arm64`; no cloud SDK linked, see `scripts/airgap-dependency-guard.sh`) next to the
`keyorix_linux_amd64` CLI and `checksums.txt`. Download them on a connected machine, check
them (`sha256sum -c --ignore-missing checksums.txt`), carry them over, and install the
server as `bin/keyorix-server`. To upgrade an install that is already running, use
["Upgrading an air-gapped install from v0.97.0"](#upgrading-an-air-gapped-install-from-v0970-with-the-way-back)
below instead: it keeps the old binary and the pre-upgrade backup the rollback needs. For
a new install, follow the offline checklist,
["Without an assistant"](../INSTALL-WITH-AI.md#without-an-assistant-offline-checklist),
not the numbered steps at the top of INSTALL-WITH-AI.md: those begin with `git clone`,
`make build` and `curl` from github.com. The checklist uses `docs/install/offline-install.sh`,
which is a file of the repository at the release tag, **not a release asset**: copy it from a
checkout on the connected machine. For PostgreSQL the same script takes `--postgres-dsn`; the
[binary-only variant](operations/pilot-install.md#binary-only-variant-no-published-images)
of the pilot install describes the same steps by hand.
Nothing in the install, the first boot, MFA enrolment, a project and secret, a live
PostgreSQL backup, the checkpoint export, a restore into a fresh database and the audit
check below contacted the network when run with v0.96.2. The same install with v0.97.0, run
inside a network namespace that has only loopback, is recorded in
[operations/airgap-proof.md](operations/airgap-proof.md).

**What the air-gapped build refuses at startup.** Options that can only work by reaching
the internet are refused before the server listens, so a config that cannot work fails at
once instead of failing later at runtime:

| Option | Refusal | Configure instead |
|---|---|---|
| `storage.encryption.key_provider.type: aws-kms`, `gcp-kms`, `azure-kms` | `encryption key_provider type "<type>" is not available in this build` | `password`, `file`, `env`, `exec`, `shamir` or `tpm` |
| `server.http.tls.auto_cert: true` (ACME / Let's Encrypt) | `server.http.tls.auto_cert: true is not available in this build` | static certificate files (`cert_file`, `key_file`) from your internal CA |

The private CA (`server.certificates.source: private-ca`), which `admin init` chooses by
default on builds after v0.97.0, contacts nothing and is not refused; give `admin init`
`--name` for the names clients type and `--root-key-export-path` for removable media. An
`acme` source is refused when its directory is a public one; an internal ACME CA is allowed.

The `auto_cert` refusal is listed in [operator/startup-refusals.md](operator/startup-refusals.md);
the KMS one is not yet. It comes from the encryption service, after the key lock is taken, so
with another server on the same data it is the "another process already holds the DEK lock"
error that shows first. Other
opt-in features that reach out when configured (SSO discovery, webhooks, SIEM sinks) are
not refused: they only contact the destination you configure.

**Prove it on your own host.** With a firewall rule that drops everything the server's
account sends off the loopback interface (it leaves the rest of the machine alone), the
rule's packet counter shows any attempt:

```sh
sudo iptables -I OUTPUT 1 -m owner --uid-owner <server uid> ! -o lo -m comment --comment airgap -j DROP
sudo ip6tables -I OUTPUT 1 -m owner --uid-owner <server uid> ! -o lo -m comment --comment airgap -j DROP
# ... run the install and the drill below as that account ...
sudo iptables -L OUTPUT -v -n -x | sed -n 3p      # pkts must still equal what it was before the run
ss -tunp | grep keyorix | grep -v -E '127.0.0.1|\[::1\]'    # no output: no non-loopback socket
sudo iptables -D OUTPUT -m owner --uid-owner <server uid> ! -o lo -m comment --comment airgap -j DROP
sudo ip6tables -D OUTPUT -m owner --uid-owner <server uid> ! -o lo -m comment --comment airgap -j DROP
```

(Run `curl -m 5 https://github.com` as that account once after inserting the rule: it must
time out, and its few dropped packets are your baseline for the counter. A DNS lookup
that goes through a local resolver stub is sent by the resolver, not by the server's
account, so this rule does not count it; the server log is the other witness: it had no
`dial`, `lookup` or `no such host` line.)

**The web UI and the API docs page make no external requests.** The server hands the operator's
browser the whole UI itself: the page shell, scripts and styles (`/assets`), the Inter and
JetBrains Mono fonts (`/fonts`) and the icon, and, when `server.http.swagger_enabled` is on
(default off), the API documentation at `/swagger/`, whose Swagger UI is vendored into the binary
(swagger-ui-dist 4.15.5, pinned by SHA-256, online validator off) instead of loaded from a CDN.
A test (`TestAirgapServedMarkupNamesNoExternalHost`
in `server/http`) fails with `file:line` if any HTML or CSS file the server serves, or any HTML/CSS
string literal in `server/http`, names an `http(s)://` or `//` host other than the XML namespace
URI `www.w3.org`. It does not read JavaScript, so it cannot see a `fetch()` inside a bundle; to
check that on your own installation, open the UI with the browser's network tab recording (or from
a machine whose firewall drops everything but your Keyorix host) and look for any request to another
host. The firewall rule above watches the server's account, not your browser.

## Importing an update bundle: the install-state record

`keyorix bundle import` writes, besides the verified components in `--dest`, a second copy of the
installed version outside `--dest`, so that deleting the whole destination cannot reset the
downgrade check to "first install" without a signal. The record lives in
`$XDG_CONFIG_HOME/keyorix/bundle-installs/` or, when that is unset, `~/.keyorix/bundle-installs/`
(directories created mode 0700 on the first import; a symlink in that path is refused). To keep
it elsewhere, for example on a mounted volume that survives a re-image, set
`KEYORIX_BUNDLE_STATE_DIR=<dir>`: the record then goes to `<dir>/bundle-installs/`. Setting it to
`-` turns the external record off, leaving only the marker file inside `--dest`; an import then
cannot tell that a wiped destination was once at a higher version, so use `-` only when the
destination is guarded some other way. If the record and the destination disagree, the import
refuses with the reset error; re-run with `--reset-install-state` only if the reset was intended.

## What a complete backup is

A complete backup is **two files' worth of content, bundled into one
archive**: the database, and every encryption key-material file (the KEK salt
and wrapped DEK — `internal/keyfiles.Registry`, the same enumeration `admin
audit` checks). Neither alone is useful: the database without the keys is
unreadable ciphertext; the keys without the database have nothing to unwrap.
`admin backup`/`admin restore` handle both together, in one archive, so you
never have to separately track which key files go with which database
snapshot.

`admin backup`/`admin restore` cover both SQLite and PostgreSQL (backup format
v2). The commands below are written for the single-binary SQLite case (stop the
server first); for the Docker Compose + Postgres variants, including the
`docker compose run` details, see [SELF_HOSTING.md §5](SELF_HOSTING.md).

## Routine backup

```sh
keyorix-server admin backup --output /path/to/keyorix-backup-$(date +%F).tar.gz
```

On SQLite this takes the same exclusive database lock every other `admin`
command does: it refuses to run alongside a live server or another `admin`
command, rather than risk an inconsistent snapshot, so stop the server first.
On PostgreSQL it reads through one `REPEATABLE READ` snapshot and works beside a
live server; pass `--exclusive` (server stopped) for the stronger lock before a
major upgrade. The master passphrase is read from `KEYORIX_MASTER_PASSWORD`,
`KEYORIX_MASTER_PASSWORD_FILE` (a file path, as the install procedure sets it),
`--passphrase-file`, `--passphrase-fd` or `--passphrase-stdin`, because the
archive manifest is signed with a key derived from it. `admin restore`,
`admin diagnose` and `admin audit export-checkpoint-key` need the same passphrase
from the same sources; `admin audit export-checkpoint` and `admin verify-audit`
do not.

**`--output` must not already exist** — each backup is a distinct,
timestamped artifact; the date-stamped filename above is not optional
decoration, it's how you avoid accidentally trying to overwrite one.

**Move the archive OFF this host.** A backup that never leaves the machine it
was taken on protects against nothing that machine itself could lose (disk
failure, ransomware, a bad `rm`). Copy it to removable media, a second host,
or an object-lock bucket before you consider the backup done.

## Exporting an audit-chain anchor (do this too, not instead)

Like every `admin` command this needs the database to itself, so run it with the
server stopped (with a server attached it refuses and names the lock file). A backup
archive's manifest is HMAC-signed with a key derived from the master
passphrase, and `admin restore` verifies it before writing anything, so a
tampered or corrupted archive is refused. That does not tell you whether the
*contents* are the history you expect: for that, the ADR-029 audit hash chain
and — for the strongest guarantee this system offers — a checkpoint anchor held
somewhere the backup's own "holder" doesn't control:

```sh
keyorix-server admin audit export-checkpoint --output /path/to/checkpoint-$(date +%F).json
```

This packages the most recently **signed** checkpoint (written periodically by
the audit-checkpoint scheduler — `audit_checkpoints.schedule`, default 24h; the
config `admin init` writes has no `audit_checkpoints:` block, so add
`audit_checkpoints:` with `schedule: "1h"` (a Go duration) to change it) into a small JSON file. Copy that file to write-once or
otherwise-external media (a burned CD/DVD, a WORM-mode USB stick, an
object-lock bucket) — **held OUTSIDE this host**, ideally not alongside the
backup archive itself. An anchor genuinely held externally is the one check
that constrains even a host admin who holds both the database and its
checkpoint signing key (see `docs/design-b4-offline-audit-verify.md` §2). If
no checkpoint has been written yet, this command fails rather than fabricate
one — wait for the scheduler's next cycle (its interval is logged at server
startup), or lower `audit_checkpoints.schedule` if you need one sooner.
The scheduler runs inside the server, but on SQLite the export takes the same
exclusive database lock as `admin backup` and is refused while the server is
running: let the server write a checkpoint, stop it, then export.

## Restoring (drill, or the real thing)

Restore into a **fresh, empty data directory**, with the **same config**
(same key-material paths) the backup was taken from. Note the host's
`.audit-highwater-witness` file lives *beside* the database: if you wipe only
`keyorix.db*` and `keys/` on the same host and restore a backup that is behind the
host's last state, restore refuses with "this backup's audit trail is N event(s)
BEHIND" and needs `--allow-rollback` (a replacement host has no witness and is
not checked, see SELF_HOSTING.md §5).

The archive holds the database and the key files only. A fresh install directory must
already contain the config (`keyorix.yaml`), `certs/`, `secrets/master_password` (the same
passphrase) and every other file the config names, such as `secrets/metrics_token`: without
them the restore stops before writing anything (for example `secret file security:
server.http.metrics_token_file ... no such file or directory`). Run it from that
directory, or pass `--config`:

```sh
keyorix-server admin restore --input /path/to/keyorix-backup-2026-09-25.tar.gz \
  --passphrase-file /path/to/master_password
```

The master passphrase is needed to check the manifest signature (same sources as
`admin backup`; without one, restore stops with "no master passphrase available").

What this does, in order:

1. The archive manifest's signature is verified before anything is written
   to disk.
2. The archive's key-file set must match this config's encryption settings
   **exactly** — a partial or mismatched key-file restore (e.g. a backup
   taken mid key-rotation) is refused outright rather than silently leaving
   the database undecryptable later.
3. Each file (database and key files alike) is written **atomically** — a
   temp file, fsynced, then renamed/linked into place — so a crash or
   failure partway through never leaves a target file truncated or
   half-written. Refuses to overwrite an existing, non-empty database or key
   file unless `--overwrite-existing` is given; with that flag, the existing
   file is moved aside to `<path>.pre-restore-<timestamp>` rather than
   truncated, so an unrecoverable mistake still has a way back.
   `--overwrite-existing` alone is for re-running a restore into an empty
   database (key files or an empty schema left by an interrupted restore):
   over a database that holds data the restore still refuses (`the restore
   target database holds data`) and changes nothing. To replace a
   deployment's data on purpose, back it up first and pass
   `--overwrite-existing --replace-existing-data`.
4. Pending migrations are applied (idempotent) — so a backup taken on an
   older binary and restored onto a newer one ends up ready to start, not
   merely restored to its old schema.
5. **`admin verify-audit` runs automatically** against the restored database
   and its verdict is printed. Restore **fails (non-zero exit)** if the audit
   chain reports BROKEN. A bare re-walk (no external anchor) can still miss
   tail-truncation or a genesis re-seed — see the next section for the
   stronger check.

Confirm the restore further:

```sh
keyorix-server admin diagnose --passphrase-file /path/to/master_password
```

### Cross-checking against the externally-held anchor

If you exported a checkpoint anchor before things went wrong, verify the
restored database against it directly. Like the other `admin` commands this takes the
database lock, so run it with the server stopped (with a server attached it exits 3 and
names the lock file); to check beside a running server, point it at a detached copy with
`--db <sqlite file>`:

```sh
keyorix-server admin verify-audit --json --anchor /path/to/checkpoint-2026-09-20.json
```

Check `.verdict == "VALID"` and `.external_anchor.supplied == true` /
`.external_anchor.authenticated == true` in the JSON output. `authenticated`
additionally requires `--checkpoint-key-file` (the KEK-derived checkpoint
signing key — never the KEK or passphrase itself). Extract it once, with the
server stopped, using the master passphrase (the same sources as `admin backup`:
`KEYORIX_MASTER_PASSWORD`, `--passphrase-file`, `--passphrase-fd` or
`--passphrase-stdin`):

```sh
keyorix-server admin audit export-checkpoint-key --output /path/to/checkpoint.key
keyorix-server admin verify-audit --json \
  --anchor /path/to/checkpoint-2026-09-20.json \
  --checkpoint-key-file /path/to/checkpoint.key
```

The file is 32 hex-encoded bytes, written `0600`, and the command refuses to
overwrite an existing path. It is never printed; the command prints only the key
version a checkpoint records, so you can match the two. **It is a shared secret:**
anyone holding it plus the database can forge a validly-checkpointed history. Keep
it with the offline auditor's media, not on the audited host, and delete it after
the check. Without it a drill sees `supplied: true, authenticated: false`, and then the anchor
is advisory only: the report's `not_proven` list says its claims "were not cross-checked
against this database". Do not count an unauthenticated anchor as a check. Read the full report's "What this run
does NOT prove" section (or `--help`) — a compliance claim from this tool
should always be read alongside what it explicitly did not check, not just
the top-line verdict.

## Upgrading an air-gapped install from v0.97.0, with the way back

One procedure, from the release you carry across to the rollback. The rules behind it are
[UPGRADING.md](UPGRADING.md) §1a (the upgrade) and §7 (why the way back is a restore);
read §7 first. `vOLD` is the release you run (v0.97.0), `vNEW` the one you move to. Every
step runs on the isolated host unless it says "connected host".

1. **Connected host: fetch and check the new release.** Download `checksums.txt`, the
   air-gapped server `keyorix-server-airgap_linux_<arch>` and the `keyorix_linux_<arch>` CLI
   of `vNEW`, plus `checksums.txt.sigstore.json` if the release has it, and a fresh Sigstore
   `trusted_root.json` ([operator/verifying-releases.md](operator/verifying-releases.md),
   "Trusted root"). Check the signature of `checksums.txt` with cosign there
   (`cosign verify-blob`, same page). A release that carries no `.sigstore.json` cannot be
   verified offline; the cosign check on the connected host is then the only signature
   check, and you carry its output across.
2. **Carry across, then check on the isolated host.** From inside the directory that holds
   the files: `sha256sum -c --ignore-missing checksums.txt`. If the release has a bundle and
   the host already has a `keyorix` CLI that contains `verify-release` (it does from the
   first release after v0.97.0; **v0.97.0's CLI does not**, so the first hop cannot use it),
   run `keyorix verify-release <dir> --trusted-root trusted_root.json --tag vNEW`: it checks
   who signed `checksums.txt` and every file against it, with no network, and prints
   `SIGNATURE VERIFIED`. Without that CLI, the checksum check against the `checksums.txt`
   that the connected host verified is what you have; say so in your change record.
3. **Keep the old binary.** Do not overwrite `keyorix-server` of `vOLD`: copy it to
   `keyorix-server-vOLD` next to its `checksums.txt` and the configuration file it ran with.
   The rollback restores with that binary, and an isolated host cannot download it again.
   (v0.97.0 published no `.sigstore.json`; its binary is checked by checksum only.)
4. **Take the pre-upgrade backup with the OLD binary, and move it off the host.** With the
   server stopped (above, "Routine backup"):
   `keyorix-server-vOLD admin backup --output pre-upgrade-<date>.tar.gz`, then
   `keyorix-server-vOLD admin verify-audit` (must be VALID) and `sha256sum` of the archive.
   Keep the master passphrase that was current when it was taken. Export an anchor too
   (above). This archive is the only way back.
5. **Upgrade.** Install the `vNEW` air-gapped server and CLI, check the configuration
   (UPGRADING.md §1a, `keyorix-server admin validate`), start it and run
   `keyorix-server admin verify-audit`, which must be VALID.
6. **Roll back, if it has to be undone.** Stop every server and replica of `vNEW`. Run
   **no** `vOLD` command on the upgraded database: its `admin backup` exits 0 with an
   incomplete archive and its `admin verify-audit` reports BROKEN on healthy data
   (UPGRADING.md §7). Put the upgraded database and key files aside, prepare an empty target,
   restore the step 4 archive with `keyorix-server-vOLD admin restore --input
   pre-upgrade-<date>.tar.gz`, and run `keyorix-server-vOLD admin verify-audit`: it must be
   VALID before you start the old server. Everything written after step 4 is gone, and so
   are revocations made after it. The checklist and the per-backend notes (`--allow-rollback`
   and when it is asked for) are in UPGRADING.md §7.

The upgrade and the restore into a fresh target were run with v0.97.0 and `main` binaries on
SQLite and PostgreSQL by `scripts/drills/upgrade.sh` (2026-12-26, passed). The offline signature
step was not run on a published release for this text: it needs a release that carries
`checksums.txt.sigstore.json`, and v0.97.0 carries no bundle.

## Automated end-to-end drill

`scripts/airgap-e2e.sh` runs this entire flow for real, in a container with
`--network none` (proving none of it needs internet access): boots a real
server, bootstraps an admin user, creates a real project + secret over the
HTTP API, waits out an audit-checkpoint cycle, exports the checkpoint anchor,
stops the server, backs up, restores into a **fresh** data directory,
verify-audits the restored database against the externally-held anchor,
boots a server against the restored data and confirms the secret **value**
round-tripped correctly — then a negative leg: corrupts a byte inside the
archive and confirms restore refuses it (non-zero exit) instead of silently
accepting damaged input.

```sh
./scripts/airgap-e2e.sh
```

Requires Docker or Podman, and `jq` on the host running the script (not
inside the container — the container never needs it). Skips cleanly (exit 0)
if neither Docker nor Podman is available; for you it is a manual drill, not a
build dependency. CI runs it against the air-gapped image (`.github/workflows/ci.yml`),
and covers the archive-parsing/atomic-write layer directly
(`server/admin/backup_restore_*_test.go`). The
script waits out a real audit-checkpoint interval, so it takes a while.

To run the drill against the air-gapped image profile, build it yourself and
point the script at it. `make build-server-airgap` builds the matching binary
and `scripts/airgap-dependency-guard.sh` checks that it links no cloud SDK:

```sh
docker build -f server/Dockerfile --build-arg BUILD_TAGS=noaws,noazure,nogcp -t keyorix-airgap .
KEYORIX_AIRGAP_E2E_IMAGE=keyorix-airgap ./scripts/airgap-e2e.sh
```

The image embeds the web dashboard, so one container serves both the API and
the UI. (Not run for this revision: container checks are pending the e2e VM. The native steps of
this page, from SQLite `admin backup` through `admin restore` into a fresh directory and the
anchored `admin verify-audit`, the `bundle import` state record, and both air-gapped build
refusals, were run on a built binary and matched the text.)

The drill runs every container as **your own uid:gid** (`--user "$(id -u):$(id -g)"`, plus
`--userns=keep-id` under rootless Podman), not as the image's uid 1001, so it works for any
account that can run Docker or Podman. The upgrade hop this runbook supports, v0.96.3 to
v0.97.0, is drilled by `scripts/drills/upgrade.sh`, not by `scripts/airgap-e2e.sh`.

## What this runbook does NOT cover

- **Postgres in `scripts/airgap-e2e.sh`.** `admin backup`/`admin restore`
  support Postgres directly (`docs/design-b3-backup-v2.md` §4, §8) — the same
  commands this runbook uses for SQLite work against a Postgres-configured
  deployment too, and `pg_dump`/`psql` remains a reasonable alternative if you
  already have a pipeline built around it (`SELF_HOSTING.md` §5). The
  container drill above runs SQLite only. The Postgres cycle (live backup,
  restore into an empty database, anchored `verify-audit`, MFA login, shares)
  is `DRILL_BACKEND=postgres scripts/drills/backup-restore.sh`
  ([operator/drill-backup-restore.md](operator/drill-backup-restore.md)).
- **Cross-backend migration (SQLite → Postgres) and version-skipping
  upgrades** are documented usage patterns of the same `admin backup`/
  `admin restore` commands — no new subcommand, no separate tool
  (`docs/design-b3-backup-v2.md` §8, `SELF_HOSTING.md` §5). An archive from
  a release that only ever wrote the older v1 (physical, SQLite-only)
  format can only restore into SQLite; restore it there first with the
  current binary, then take a fresh backup of that to move it onward.
