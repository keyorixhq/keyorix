# Migrate secrets from HashiCorp Vault (or OpenBao) to Keyorix

`keyorix-migrate` imports a Vault (or OpenBao) KV tree into Keyorix over the
public REST API. It is a separate tool and binary from the `keyorix` CLI — see
`docs/design-keyorix-migrate.md` for why. This guide walks through a typical
one-time migration of an existing, possibly orphaned Vault install.

## The shortest path: assess, dry run, migrate one project, verify

Every run is a **dry run** until you pass `--apply`. One run moves one Vault path into one
Keyorix project and environment; repeat it for the next. Read
[what moves and what does not](demo/vault-migration.md) (evidence:
[specs/vault-migration-fidelity.md](specs/vault-migration-fidelity.md)) before you plan a
cutover: only the latest version of each secret moves, and Vault's access model gets a
reviewed proposal, not an automatic copy.

**Before you start** you need a running Keyorix server and a login: steps 1 to 4 of
[getting-started.md](getting-started.md) (stop before the first secret if you like). The
commands below run from that directory.

**1. Get `keyorix-migrate`** (macOS on Apple silicon shown; for another platform change `P`
as in [getting-started.md](getting-started.md); on Linux use `sha256sum -c --ignore-missing`):

```bash
P=darwin_arm64
BASE=https://github.com/keyorixhq/keyorix/releases/latest/download
curl -fsSLO $BASE/keyorix-migrate_$P
curl -fsSLO $BASE/checksums.txt
shasum -a 256 -c --ignore-missing checksums.txt   # must say OK
mv keyorix-migrate_$P keyorix-migrate && chmod +x keyorix-migrate
```

**2. Assess (optional, read-only).** `scan` writes a health report on your Vault (version,
seal, audit devices, policy sprawl, and what this tool can and cannot import). It only sends
`GET` and `LIST` requests and never reads secret values
([vault-health-scan.md](vault-health-scan.md)). Put a read-only Vault token in `vault.token`
(0600, made with an editor so it stays out of your shell history):

```bash
./keyorix-migrate vault scan --addr https://vault.example.com:8200 --token-file ./vault.token --output vault-scan
```

It writes `vault-scan.md`, `vault-scan.json` and `vault-scan.html`.

**3. Pick the target and mint a token.** Find the project and environment IDs, then create a
token that can only touch that one environment. It needs **both** `secrets.read` and
`secrets.write`: the tool looks up each name before it writes, and with `secrets.write`
alone every item fails with `look up secret failed: Insufficient permissions (HTTP 403)`.

```bash
./keyorix project list
./keyorix project environments 1
./keyorix pat create --name vault-migration --project-id 1 --environment-id 1 --scope secrets.read --scope secrets.write --expires <YYYY-MM-DD>
```

The token is shown once. Save it to `keyorix.token` (0600) with an editor, not on a command
line.

**4. Dry run.** Nothing is written:

```bash
./keyorix-migrate vault --ca-file certs/server.crt \
  --server https://localhost:8080 --token-file ./keyorix.token \
  --project 1 --environment 1 \
  --vault-addr https://vault.example.com:8200 --vault-token-file ./vault.token \
  --vault-mount secret --vault-path payments
```

The Vault token here has to read the values, which the scan-only policy of step 2 does not
allow: with it the dry run stops with `vault denied access (HTTP 403) for .../v1/secret/data/...`.
Add `read` on `secret/data/<path>/*` and `read` plus `list` on `secret/metadata/<path>/*`
(for a KV v1 mount, `read` and `list` on `<mount>/*`) to the token, or use a second one.

A Vault field that is a string is stored as it is; a field that is an object, array, number or bool is stored as its compact JSON text (for example `{"a":"b"}`), and the plan prints a `note:` line counting those fields.

Read the plan (`create`, `update`, `skip`, `conflict`) and the summary line: it must say
`0 error`. A dry run that found errors ends its output with `N errors, nothing written` and then
an `Error: dry run found N errors; ...` line on stderr, and exits non-zero (1), so a script can
chain it with `--apply`; a clean dry run exits 0. `--apply` exits non-zero (1) when any item
failed, lists each one under `Failed items:` and ends on `N items failed, M written`
([#6107](https://github.com/keyorixhq/keyorix/issues/6107)). Its summary line counts what was
written, not what was planned ([#6118](https://github.com/keyorixhq/keyorix/issues/6118)): an item
whose write failed (HTTP 429, a 5xx, `toolarge`, a network error) is counted under `error`, not
under the `create` or `update` it was planned as, so `0 error` on that line means every item was
written. The report is a cross-check, not a requirement:
`jq -s 'map(select(.outcome=="error")) | length' migration-report.json` prints the same number
as the `error` count (on the output, `grep -cE '^(error|toolarge) '` does too). A value above
Keyorix's default `max_secret_size` (64 KiB) but at most 1 MiB is `create` in the dry run, with a
warning in its reason; if the server refuses it on `--apply`, it shows as `toolarge`, is not
written, is counted under `error`, and a notice line follows the summary. A value above 1 MiB, the
hard maximum no server configuration can raise, is a plan-time `error` shown as `toolarge`: it
is counted under `error` and the dry run exits 1. A server on the default rate limit (50 requests/s, burst 100) answers a migration
of a few hundred secrets with `HTTP 429` for many items, and the tool does not retry
([#6106](https://github.com/keyorixhq/keyorix/issues/6106)): raise `server.http.ratelimit`
for the run, or migrate one sub-path at a time. `--ca-file`
(or `KEYORIX_CA_FILE`, the same variable the `keyorix` CLI reads) is only for a Keyorix server
that uses the self-signed certificate from `admin init` or a private CA: the Keyorix server's
certificate is then checked against exactly that file. Leave it out when the server has a
certificate your system trusts. There is no option to skip TLS verification. For a Vault behind
a private CA add `--vault-cacert <pem>`.

**5. Migrate.** Same command, plus `--apply` and a report:

```bash
./keyorix-migrate vault --ca-file certs/server.crt \
  --server https://localhost:8080 --token-file ./keyorix.token \
  --project 1 --environment 1 \
  --vault-addr https://vault.example.com:8200 --vault-token-file ./vault.token \
  --vault-mount secret --vault-path payments --apply --report ./migration-report.json
```

Re-running is safe: items already imported and unchanged are skipped. If any item fails to
write, `--apply` prints each failed path with its reason (never a value), ends with
`N items failed, M written` and exits non-zero. A `429` or `503` from Vault or the Keyorix server
is retried a few times, honouring `Retry-After`, before the item counts as failed.

**6. Verify.** The report lists every item and its outcome and never a value. Then read a
secret back and compare it with Vault. A multi-field Vault secret becomes one Keyorix secret per
field, named `<path>-<field>` with `/` turned into `-`:

```bash
./keyorix secret list
./keyorix secret get --name payments-db-password --show-value
```

**7. Revoke the migration token** (`pat list` shows its ID):

```bash
./keyorix pat list
./keyorix pat revoke <id>
```

**Access policies and roles** (AppRole, Kubernetes auth, policies) are a separate, reviewed
step: `keyorix-migrate vault plan-access`, read the report, then `apply-access`. See
[demo/vault-migration.md](demo/vault-migration.md) and the sections below. These two commands
read and create roles and machine identities in Keyorix, so the environment-scoped migration
token from step 3 is not enough: `plan-access` with it stops with `list machine identities
failed: Insufficient permissions (HTTP 403)`. Use a token made without `--scope`
(`pat create --name vault-access-migration --expires <date>`), and revoke it afterwards.
On the Vault side, the token needs the policy in [vault-health-scan.md](vault-health-scan.md)
with the corrections listed there.

**What was run for this page.** On 2026-12-16, macOS on Apple silicon, release v0.97.0:
`scan`, the dry run, `--apply`, the report and the read-back ran against a local stand-in for
Vault's KV API (`scripts/demo/fakevault`, three fixture secrets), not a real Vault. The
`--vault-token-file` and `--vault-cacert` forms, `pat revoke`, `plan-access` and `apply-access`
were checked against `--help` only. The `--ca-file` flag, the missing-scope message and the
non-zero exit of a dry run with errors were added after that walk-through and are covered by
unit tests, not yet by a run against a release binary. The access mapping against a real OpenBao is recorded under
"Recorded results" below, and the whole flow (`scan`, dry run, `--apply`, `plan-access`,
`apply-access`) against a real OpenBao and a native Keyorix server in "Full flow against a real
OpenBao, 2026-12-25".

## Reference

**Not sure yet whether — or how badly — you need to migrate?**
[`keyorix-migrate vault scan`](vault-health-scan.md) is a free, strictly
read-only health check for your existing Vault install (same binary, no
separate download) — version/EOL, seal config, audit devices, policy
sprawl, and more, plus a "migration readiness" summary of what this tool
can and can't import. Safe to run against production.

Every run defaults to a **dry run**: it prints what it would do without
writing anything. Nothing changes until you pass `--apply`.

## 1. Get `keyorix-migrate`

Download the release binary for your platform from
[the latest GitHub Release](https://github.com/keyorixhq/keyorix/releases/latest)
(named `keyorix-migrate_<os>_<arch>`, e.g. `keyorix-migrate_linux_amd64`) and
verify it against the release's signed `checksums.txt` — see
[SECURITY.md](../SECURITY.md#verifying-a-release) for the full verification
steps:

```
curl -LO https://github.com/keyorixhq/keyorix/releases/latest/download/keyorix-migrate_linux_amd64
chmod +x keyorix-migrate_linux_amd64
./keyorix-migrate_linux_amd64 --help
```

Or build from source:

```
git clone https://github.com/keyorixhq/keyorix.git
cd keyorix/migrate
make build
./bin/keyorix-migrate --help
```

**Air-gapped or Vault-only installs:** the default build also compiles in the
AWS/Azure/GCP cloud sources and their SDKs (see
`docs/migrate-from-cloud.md`'s size table). If you only need the Vault
source — the common case for an air-gapped or on-prem environment with no
cloud secret manager to migrate from — use `make migrate-vault-only`
instead, which excludes all three cloud SDKs via build tags and produces a
~10MB binary (vs. ~32MB with every source compiled in):

```
make migrate-vault-only
./bin/keyorix-migrate-vault-only --help
```

## 2. Create a least-privilege Keyorix token

`keyorix-migrate` needs a Personal Access Token (PAT) scoped to read and write
secrets in the one project/environment you're migrating into. Don't reuse a
broad/admin token for this — mint one specifically for the migration and
revoke it afterward:

```
keyorix pat create \
  --name "vault-migration-2026-09-25" \
  --project-id 7 --environment-id 3 \
  --scope secrets.read --scope secrets.write \
  --expires <RFC3339 time about 24h ahead>    # ~24h out is usually enough for one run
```

This prints the raw token once — save it somewhere your shell history won't
keep it (see step 3). `--project-id`/`--environment-id` confine the token to
exactly the project/environment you're migrating into; the two scopes mean it
can't do anything else with your account, even if it leaked.

> **Both scopes are needed.** The look-up that runs before each write needs
> `secrets.read`. With `secrets.write` alone every item fails with
> `look up secret failed: Insufficient permissions (HTTP 403)`
> (walked 2026-12-16, v0.97.0; see also
> [the shortest path](#the-shortest-path-assess-dry-run-migrate-one-project-verify)).

`keyorix-migrate` checks this token before doing anything — before even
printing the dry-run plan, and again right before `--apply` executes — and
refuses to proceed if it's revoked, expiring within the next hour, scoped
to the wrong project/environment, or missing one of the two scopes it needs
(`secrets.read` to look names up, `secrets.write` to write); the error names
the missing scope. If you hit that check on a real migration run, the token's
scope or expiry is the first thing to check.

**When you're done, revoke it:**

```
keyorix pat list                  # find its ID
keyorix pat revoke <id>
```

## 3. Pass credentials safely

`--token`, `--vault-token`, and `--vault-secret-id` all warn if you pass them
directly on the command line (they end up in `ps` output and your shell
history). Prefer one of:

- **Environment variables** (the default `keyorix-migrate` documents):
  ```
  export KEYORIX_TOKEN=kx_pat_...
  export VAULT_TOKEN=hvs....
  ```
- **A file**, or stdin, via the sibling `--*-file` flag:
  ```
  keyorix-migrate vault --token-file ./keyorix.token --vault-token-file ./vault.token ...
  # or, piping from stdin with "-":
  echo "$VAULT_TOKEN" | keyorix-migrate vault --vault-token-file - ...
  ```

## 4. Dry run

```
keyorix-migrate vault \
  --server https://keyorix.example.com \
  --project 7 --environment 3 \
  --vault-addr https://vault.example.com:8200 \
  --vault-mount secret \
  --vault-path payments
```

This prints a plan: every Vault path found, what Keyorix secret name it maps
to, and whether it would be `create`d, `update`d, `skip`ped (already imported
and unchanged), or is a `conflict` (a secret already exists at that name that
this tool didn't create — resolve by renaming one side, or re-run with
`--apply --force` to overwrite it; `--force` is refused without `--apply`).
Nothing is written yet.

A Vault path whose latest version was deleted shows up as `skip`, with the
reason — not silently missing from the plan.

## 5. Apply

Once the plan looks right:

```
keyorix-migrate vault \
  --server https://keyorix.example.com \
  --project 7 --environment 3 \
  --vault-addr https://vault.example.com:8200 \
  --vault-mount secret \
  --vault-path payments \
  --apply \
  --report ./migration-report.json
```

`--report` writes a machine-readable, one-line-per-item JSON log — useful for
auditing exactly what happened, or for scripting a check afterward. It never
contains a secret value.

**Re-running is safe.** `keyorix-migrate` identifies secrets it already
imported by a stable ID stored in each secret's metadata, not just by name —
running the same command again only touches items whose source value
actually changed. If a run gets interrupted partway through, just run it
again; already-imported items are skipped, not duplicated.

## Connecting to a Vault behind a private CA

If your Vault (common for on-prem and air-gapped deployments) is signed by an
internal CA rather than a public one:

```
--vault-cacert /path/to/internal-ca.pem
```

or, for a directory of CA certs:

```
--vault-capath /path/to/ca-certs/
```

There is no option to skip TLS verification — connecting to a private-CA
Vault always means trusting that CA explicitly, not turning verification off.

## AppRole authentication

Instead of a Vault token, you can authenticate with an
[AppRole](https://developer.hashicorp.com/vault/docs/auth/approle):

```
--vault-role-id <role-id> \
--vault-secret-id-file -   # or --vault-secret-id, with the same insecure-flag warning
```

## What gets imported

- The latest version of every KV v1 or v2 secret under `--vault-path`,
  recursively. **Older versions are not imported** (see
  `docs/design-keyorix-migrate.md`'s "All-versions" section) — the Keyorix
  secret's metadata records which Vault version and creation time it came
  from, so this is recoverable information, not a silent loss.
- A multi-field Vault secret (e.g. `{"user": "...", "pass": "..."}`) becomes
  one Keyorix secret per field, named `<path>-<field>`.
- Vault's KV v2 custom metadata is copied onto the Keyorix secret's own
  metadata, prefixed `vault.` (e.g. Vault's `owner` custom-metadata key
  becomes Keyorix's `vault.owner`).
- **Secret values are never printed, logged, or written to the JSON report**
  — only names, paths, and outcomes.

## Not yet supported

- `--all-versions` (importing every historical Vault version, not just the
  latest) — deferred, see above. The flag exists and returns a clear error
  rather than silently behaving like latest-only.

AWS Secrets Manager, Azure Key Vault, and GCP Secret Manager sources are
also supported — see `docs/migrate-from-cloud.md`.

## Validating the access mapping against a real Vault

`vault plan-access` maps Vault policies and auth-method roles to Keyorix roles under
one rule: a migrated grant is narrower than Vault's, never wider. Its unit tests
decode Vault-shaped JSON fixtures (`migrate/internal/accessplan/testdata/vaultapi`,
with a README naming the Vault version each file follows), but those fixtures were
written from the API documentation, not captured from a server. The `vaultreal` test
checks the same rule against a real Vault or OpenBao: it seeds policies and AppRole
roles through the HTTP API, runs the plan-access reads and planner, runs apply-access's
`Apply` against an in-memory writer (no Keyorix server is involved) and audit-access's
audit, then, for every seeded secret, asks Vault (`sys/capabilities-self`, with the
AppRole token of the role the identity was migrated from) what that role can do and
fails if a migrated grant allows more.

Use a **throwaway dev-mode server**: the run writes policies and roles named
`kxrs-*`, a KV v1 mount `kxrs-kv1/`, and placeholder secrets under `secret/team-a/`,
and removes them afterwards on a best-effort basis. It expects the dev server's
KV v2 mount at `secret/`.

The easy way, with no Docker: point `scripts/vault-migration-testbed/run-real.sh` at an
OpenBao or Vault binary (`BAO_BIN=/path/to/bao`; OpenBao releases are at
<https://github.com/openbao/openbao/releases>). It starts `server -dev` on a free
loopback port (`VAULT_PORT`, default 18200) with a random root token that only lives in
the environment of the server and the test, runs the tagged test, and stops the server
and removes its work directory on every path. It refuses to run if something already
answers on the port, and a skipped test counts as a failure. Its own logic is covered by
`run-real-selftest.sh` (run by `go test ./scripts/vault-migration-testbed`).

By hand, against a dev server you started yourself (the address and a root token come
from the environment; neither is stored anywhere). The `migrate` module is not part of
the repository's `go.work`, so `GOWORK=off` is required:

```bash
export KEYORIX_TEST_VAULT_ADDR=<dev server address>
export KEYORIX_TEST_VAULT_TOKEN=<its root token>
GOWORK=off go -C migrate test -tags vaultreal -run TestVaultReal -count=1 -v ./internal/accessplan
```

Without both variables the test skips and says why. The run is not part of any CI job.
A failure line names the case, the secret path, the Keyorix permission and what
Vault's capabilities were. A seeding failure (Vault refusing a policy text, a field
spelled differently) is a finding about the fixtures or the planner's assumptions:
report it rather than editing the seed to pass.

What the run does not cover: Kubernetes and userpass roles (the seeded principals are
AppRole), the Keyorix side beyond "a grant covers its whole project/environment", and
values (no secret value is read).

### Recorded results

First real-server run, 2026-12-02, on a Mac (darwin/arm64) with a native dev server and no
Docker:

| Server | Run | Result |
|---|---|---|
| OpenBao v2.7.3 (commit 0439ef5, released 2026-11-19), `server -dev` | `TestVaultReal_PlanApplyAuditEquivalence`, 13 seeded AppRole principals | PASS, twice in a row against the same server (the cleanup leaves it reusable) |
| OpenBao v2.7.3, same binary | `scripts/demo/vault-migration-demo.sh` (`BACKEND=openbao VAULT_BIN=<bao>`): scan, plan, plan-access, apply, apply-access, access-equivalence check | PASS end to end; 3 secrets imported, 1 machine identity, 3 allowed reads, none beyond what Vault's `capabilities-self` allows, negative control denied |

In the test run, 5 of the 13 principals received a grant (a plain read, a project-wide
read, a write-only, a KV v1 mount, a commented-out stanza next to a live one) and
the other 8 were refused as designed (four deny shapes, a `parameters` constraint, `sudo`,
list-only, patch-only). No migrated grant was wider than Vault's own `sys/capabilities-self`
for the AppRole token it came from, `Apply` reported no error, and the audit reported no
legacy widened grant that the current plan still creates.

**Open gap:** this is OpenBao, not HashiCorp Vault. HashiCorp Vault has not been run
against this test (it needs the e2e VM's Docker or a Vault binary): HashiCorp Vault
validation stays **pending e2e VM**. A case that behaves differently between the two is
to be documented here, not coded around in the mapping.

### Full flow against a real OpenBao, 2026-12-25

The steps of the shortest path, plus `plan-access` and `apply-access`, run as written above
against a real OpenBao and a native Keyorix server, on a Mac (darwin/arm64) with no Docker.

| Part | What it was |
|---|---|
| Source | OpenBao v2.7.4 (commit d4c9022, committed 2026-12-17), `server -dev` on loopback over plain HTTP, token auth, a fixed dev root token |
| Seed | `scripts/vault-migration-testbed/seed-native.sh` (run once, on a fresh server): KV v2 `secret/` and `team-b/`, KV v1 `kv1-legacy/`, 319 secret fields in all; nested paths; a path and key name with a space and unicode; an empty value, a 60 KB value, a 100 KB value, a base64 value, a JSON value, multi-line values with and without a trailing newline; a KV v2 secret with five versions and one soft-deleted behind the latest; a soft-deleted and a destroyed latest version; nine policies (read, write, glob, templated, deny overlap, one secret, list-only, `sudo`, KV v1); nine AppRole roles, two Kubernetes roles, one userpass user, one token |
| Target | `keyorix-server` from this checkout on SQLite, HTTPS with the self-signed certificate (`--ca-file`), set up with the steps of getting-started.md |

| Step | Command (flags abbreviated) | Exit | Result |
|---|---|---|---|
| 2. scan | `vault scan --addr <addr> --token-file vault.token --output vault-scan` | 0 | 17 findings, 4 not checked: `audit-devices`, `approle-secret-id-hygiene`, `token-accessor-count` denied ([#6105](https://github.com/keyorixhq/keyorix/issues/6105)), `root-tokens` by design |
| 4. dry run, scan token | `vault ... --vault-mount secret --vault-path payments` with the step-2 token | 1 | `vault denied access (HTTP 403)` on the first value read: the doc now says the token needs read access |
| 4. dry run | same, with a token that can read `payments` | 0 | 7 create, 0 error; ends with `Dry run only — pass --apply to execute this plan.` |
| 4. dry run, whole mount | `--vault-mount secret`, default rate limit | 1 | 166 create, 3 skip, 150 error (HTTP 429); ends `150 errors, nothing written`, then `Error: dry run found 150 errors; ...` ([#6106](https://github.com/keyorixhq/keyorix/issues/6106)) |
| 5. migrate | `--vault-path payments --apply --report ./migration-report.json` | 0 | 7 create, 0 error |
| 5. migrate, whole mount, default rate limit | `--vault-mount secret --apply` | 0 | run 1: 247 create, 3 skip, 69 error; run 2: 62 create, 36 skip, 221 error; later runs stopped at the preflight with HTTP 429. Exit 0 with errors ([#6107](https://github.com/keyorixhq/keyorix/issues/6107)). The `create` counts include writes that failed with HTTP 429 ([#6118](https://github.com/keyorixhq/keyorix/issues/6118)): run 2 found only 36 secrets of run 1 to skip |
| 5. migrate, whole mount, `ratelimit` 1000/s, burst 2000 | `--vault-mount secret --apply` | 0 | 151 create, 168 skip, 0 error (150 secrets written; the 151st `create` is the 100 KB value, shown as `toolarge`, not written) |
| 5. again | same | 0 | 1 create (the same `toolarge` item), 318 skip, 0 error: nothing is written twice |
| 5. KV v1 and second KV v2 | `--vault-mount kv1-legacy`, `--vault-mount team-b`, `--apply` | 0 | 4 create and 1 create, 0 error |
| 6. verify | `secret list`, `secret get --name payments-db-primary-password --show-value` | 0 | 7 secrets listed after the payments run; the value is the one in OpenBao |
| plan-access | `vault plan-access --path-map secret/data/payments=1:2 --k8s-issuer <url> --output access-plan`, an unscoped Keyorix token | 0 | 10 to create, 9 need human review (see below) |
| apply-access | `vault apply-access --plan access-plan.json --credentials-out migrated-credentials.txt` | 0 | 9 created, 1 skipped (already applied), 0 failed |
| audit verify | `keyorix audit verify` on the target | 0 | `Audit chain: VALID`, 1863 chained events, 0 unchained |

**Values.** Five values were compared with OpenBao byte for byte (same size and SHA-256 of the
`secret get --show-value` output and the `bao kv get -field=value` output): a multi-line
PEM-shaped value, a second one ending in a newline, a 5464-byte base64 value, a two-line value
and a value ending in two newlines. All five are identical. The unicode path and field names
(`payments/team a/crédentials`, field `密码`) were imported under their derived names and
listed; their values were not compared. The empty
value, the soft-deleted latest and the destroyed latest are `skip` with their reason, and the
`secret/versioned/rotating-key` secret imports its latest version (v5; v2 was soft-deleted).

**Access mapping.** `plan-access` and `apply-access` did what ADR-114 describes: the two payments
AppRole roles became machine identities with a freshly issued credential and the roles
`vault-migrated-read` and `vault-migrated-read-write`; the Kubernetes role bound to one exact
service account became a machine identity with an OIDC binding; unmappable, with the reason
printed: the deny overlap, the whole-mount globs (`secret/data/*`, `kv1-legacy/*`), the list-only
stanza, the one-secret path, `sudo`, the templated path, the wildcard Kubernetes role and the
userpass user. The check against the role grants is behavioural: for both migrated AppRole
identities and six secrets, the Keyorix read with the migrated credential was compared with
what OpenBao's `sys/capabilities-self` says for that AppRole's own token. All 12 pairs agree:
the four payments secrets are readable in the mapped environment (HTTP 200) and in no other
(HTTP 403), `bulk/` and `users/` are denied in both systems.

**Where the documented flow did not hold as written** (fixed in this page unless an issue is
named): the Vault token of step 2 cannot do step 4 (above); the migration token of step 3 cannot
run `plan-access` (above); the last line of a failing dry run; how a value over
`max_secret_size` shows up; the summary line of `--apply`, which counted failed writes under
`create`/`update` ([#6118](https://github.com/keyorixhq/keyorix/issues/6118); fixed, the line
now counts failed writes under `error`); the scan policy ([#6105](https://github.com/keyorixhq/keyorix/issues/6105)) and the silent empty
plan ([#6104](https://github.com/keyorixhq/keyorix/issues/6104)); the missing retry on 429
([#6106](https://github.com/keyorixhq/keyorix/issues/6106)); the exit code of `--apply`
([#6107](https://github.com/keyorixhq/keyorix/issues/6107)).

**What this run did not cover.** HashiCorp Vault (not run; OpenBao only); Vault Enterprise
features and namespaces; auth methods other than a token for the migration itself (AppRole,
Kubernetes and userpass exist only as source data); a Vault cluster (one dev node); TLS to the
source (plain HTTP on loopback, so the `https://` addresses in steps 2 to 5 were not
exercised); the release binaries (built from the checkout); a Keyorix server on PostgreSQL (the
sandbox this was run in could not start the PostgreSQL helper; the SQLite run is complete and
the PostgreSQL run is still to be done); KV v2 `check-and-set` and versions older than the
latest.
