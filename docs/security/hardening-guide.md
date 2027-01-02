# Keyorix Production Hardening Guide

> **Positioning.** A checklist for taking a Keyorix deployment from default
> configuration to a production-appropriate one. Config keys are named as they
> appear in `keyorix.yaml` (the structs are in `internal/config/config.go`);
> `keyorix-server admin validate --posture` reports the deviations it can check
> mechanically. If a key here doesn't match your running version, check that
> file directly rather than assuming this guide is current. See
> [`../security/architecture.md`](./architecture.md) for what each mechanism
> does and why, and [`../security/threat-model.md`](./threat-model.md) for the
> risk each item addresses.

## Reading `admin validate --posture`

Every deviation line carries a category and an origin, `[category/origin]`:

- **`explicit`** — the config file writes the setting. This includes a weakening
  written under a deprecated pre-`insecure_` name (for example
  `security.allow_unsafe_file_permissions`): the old name is mapped to its
  current one with the same alias table the server uses when it loads the file
  (`internal/config/insecure_settings_aliases.go`, fallback-chain entries
  included), so renaming a key never turns an explicit choice into a default.
- **`shipped-default`** — the file says nothing and the weak state is what the
  server resolves an absent key to. Reported all the same; the fix is to set the
  hardened value explicitly.

Both origins count toward the exit code. Two findings under the
`break-glass-review` category come from the break-glass review requirement
(ADR-112 §3):

- **Unreviewed activations.** Every break-glass activation older than
  `break_glass.review_window` (default 72h) that nobody has reviewed. The line
  lists each activation id, project and activation time, never its
  justification. A degraded activation (activated while the audit log refused
  writes) is listed whatever its age. Reported whether or not
  `break_glass.enabled` is set, because turning the feature off does not review
  what was activated. *Remediation:* have a second administrator review each
  activation.
- **Independent review impossible.** The install has exactly one administrator.
  Self-review is refused, so that administrator cannot have their own
  activations reviewed, and no second administrator exists to provide
  independent review. It is reported even when every activation has been
  reviewed. Skipped while `break_glass.enabled` is false, since nothing can
  then be activated.
  *Remediation:* add a second administrator.

If the activation query fails, the report says the check was **not evaluated**
(a deviation), never a clean pass.

The report also prints, as an informational line, whether each listener that
terminates TLS runs the default TLS mode (1.2 floor) or `tls_mode: strict`
(TLS 1.3 only). Neither is a deviation.

The output also has a **WARN** section
for findings that are not deviations from the baseline: they are printed, and
never change the exit code. One finding there comes from the database:

- **Every administrator is managed by an identity provider.** An administrator
  account created by SSO sign-in or provisioned by SCIM has an `external_id`; a
  local account does not. If every global administrator has one, an identity
  provider outage, or the provider deprovisioning those accounts, leaves no
  administrator who can sign in. *Remediation:* keep at least one local
  administrator account as a break-glass account (with MFA enrolled and its
  credentials stored offline), and know the local recovery procedure,
  `keyorix-server admin recover-admin`. The check does not warn when at least
  one local administrator exists, or when there is no administrator at all.

The other WARN lines come from the config file alone. Each names the setting,
its value and the fix. A value exactly at the limit prints nothing, and a
setting whose feature is switched off prints nothing.

| Setting | Warns when | Why it matters |
|---|---|---|
| `password_policy.min_length` | below 12 | short passwords are accepted |
| `password_policy.reject_common_passwords` | `false` | common passwords are accepted |
| `password_policy.reject_personal_info` | `false` | a password containing the user name or e-mail is accepted |
| `password_policy.history_count` | `0` | users can reuse their previous passwords |
| `sso.providers[].default_role` | `super_admin`, `admin` or `system_admin` while `auto_provision` is `true` | every first-time SSO user becomes an administrator |
| `security.login_lockout.max_attempts` | above 20 | lockout gives little brute-force protection |
| `security.login_lockout.window`, `base_cooldown`, `max_cooldown` | below 1 minute | failed logins are forgotten, or a locked account is released, almost at once |
| `environment` | `development` | browser requests from local development origins are allowed |
| a listener's bind address | not loopback | the listener is reachable from the network |
| `storage.database.audit_durability` | `standard` | an OS crash or power loss can lose the last audit rows |
| `audit_checkpoints.schedule` | above 24h | the audit chain is signed and re-verified only that often |
| `session.access_ttl` | above 24h | a stolen access token stays valid that long |
| `session.absolute_ttl` | above 7 days | a session lives that long without a new sign-in |
| `server.http.trusted_proxies`, `server.grpc.trusted_proxies` | an entry that matches every address (`0.0.0.0/0`, `::/0`) | any client can forge `X-Forwarded-For` and bypass per-IP rate limits |
| `server.http.ratelimit`, `server.grpc.ratelimit` | `requests_per_second` or `burst` above 1000 | rate limiting is effectively off |
| `break_glass.max_ttl`, `break_glass.default_ttl` | above 24h | an emergency grant stays active that long without re-approval |
| `oidc.issuers[].max_token_age_seconds` | above 86400 | old federated tokens stay replayable |
| `classification.restricted_mfa_stepup_window_minutes` | above 60 | one MFA check unlocks restricted secrets for that long |
| `credential_delivery.setup_token_ttl` | above 7 days | a leaked setup link stays usable that long |
| `dynamic_secrets.max_lease_ttl` | above 90 days | a generated database credential can live that long |

Three notes on reading them:

- A zero, negative or unparseable duration is not a finding: the server uses
  the built-in default for it, and so does this report.
- `sso.providers[].default_role` is checked against the built-in administrator
  role names. A custom role that grants administrator rights is not recognised
  here, so review a custom `default_role` by hand.
- In proxy mode (`server.certificates.source: proxy`) the server refuses to
  start with an HTTP `trusted_proxies` entry that matches every address, so
  there is no warning for it.

`keyorix-server admin migrate` runs the same configuration validation as
`serve` and refuses a config `serve` refuses, before it opens the database.

## 1. Transport (TLS)

| Setting | Key | Recommendation |
|---|---|---|
| Require TLS on every listener | `security.require_transport_tls` | `true` in production. Refuses to start an enabled HTTP/gRPC listener with no TLS configured — fail closed rather than silently serving bearer tokens and secret values in cleartext. Leave `false` only if a TLS-terminating reverse proxy sits in front (the server still warns loudly if it ends up serving cleartext either way). |
| Server-terminated TLS | `server.http.tls.{enabled,cert_file,key_file}`, `server.grpc.tls.{enabled,cert_file,key_file}` | Set both if not using a front proxy or the Caddy profile. |
| Cipher suite allowlist | `server.http.tls.allowed_ciphers` / `server.grpc.tls.allowed_ciphers` | Leave unset to use the built-in secure AEAD-only default; only set to *further* restrict — any name outside `SecureCipherSuiteNames` is rejected at startup, not silently ignored. |
| TLS 1.3-only | `server.http.tls_mode` / `server.grpc.tls_mode` (`"strict"`) | Set once every client that will ever connect can speak TLS 1.3 — the default (1.2 floor, forward-secret AEAD ciphers) is already compliant, not a weaker fallback to graduate away from on a fixed timeline; `allowed_ciphers` has no effect once set. |
| Bundled auto-HTTPS | `docker compose --profile tls up` | Simplest path for a real public domain — auto-provisions a publicly-trusted certificate via Caddy. |

**Legacy `tls.auto_cert` stores its keys unsealed.** `server.http.tls.auto_cert: true` keeps
the ACME account key and the certificate keys as plaintext PEM under the `certs/` directory
(`autocert.DirCache`, directory mode 0700; `server/tls_config.go`). That is the same posture as
`tls.key_file`: protection is the file system and the account that owns it. The promise that
the certificate keys are sealed under the data-encryption key (DEK) applies to
`server.certificates.source: acme` only
([UPGRADING note, section 6zzzzzn](../UPGRADING.md)). Prefer `source: acme` over
`auto_cert`.

**`cert_file` and a CA file are on different sides.** `server.*.tls.cert_file` (with `key_file`)
is the certificate the *server presents*. The server's `tls.Config` is built with a
certificate callback only (`server/tls_config.go`, `server/grpc/server.go`; the key set is
`TLSConfig` in `internal/config/config_server.go`): there is no server-side `tls.ca_file`,
and no client-CA or mutual-TLS setting, so the server asks clients for no certificate and
verifies none. The CA a *client* trusts for that certificate is the client's own setting:
the CLI's `ca_file` (`--ca-file`, `KEYORIX_CA_FILE`, `keyorix config set ca_file`; for a
self-signed `cert_file`, the certificate itself), or the system roots when unset. The
third CA in the product, `storage.database.ssl_root_cert`, is what the server trusts when
it connects to PostgreSQL. With a TLS-terminating proxy in front, the proxy's certificate
is the one clients must trust and the backend's `cert_file` is not involved. Detail and
examples: [CONFIGURATION.md](../CONFIGURATION.md) ("Which side verifies what").

## 2. Encryption key management

| Decision | Key | Recommendation |
|---|---|---|
| KEK source | `storage.encryption.key_provider.type` | For production, prefer `aws-kms` / `gcp-kms` / `azure-kms` over `password` (the default). This is the single highest-leverage decision in this guide — with a file/password-derived KEK, host root already has everything (see `threat-model.md` §5.1); with a KMS-backed KEK, a copy of the disk or of the data directory does not carry the KEK, but code running on the host with the host's cloud credentials can still ask the KMS to unwrap it, so scope the credentials and watch the KMS's own audit log. `tpm` binds the KEK to one TPM chip: a copy of the disk or the data directory does not open on another machine (verified against a reference TPM; hardware validation is pending). Today the seal is not bound to the boot state, so anyone who can run code on that machine can ask the TPM for the key; it is not a protection against host compromise (`threat-models/tpm-sealed-kek.md`). |
| KMS install binding | `storage.encryption.key_provider.kms_encryption_context` | Set to a value unique to this install (e.g. `{keyorix-install: <id>}`) if multiple Keyorix installs share one cloud CMK — prevents a different install's wrapped KEK from being planted and decrypting under this install's identity. Not supported for `azure-kms` (hard startup error if attempted, not a silent no-op). |
| Fallback chain | `storage.encryption.key_provider.fallbacks`, `.insecure_allow_weaker_kek_fallback` (deprecated alias: `allow_weaker_fallback`) | Do not set `insecure_allow_weaker_kek_fallback: true` in production unless actively migrating — it is what allows a transient KMS/TPM outage to silently downgrade the deployment's real security floor. |
| Key-material file ownership | `KEYORIX_MASTER_PASSWORD_FILE`, `key_provider.env_var` + `_FILE`, `shamir_share_env` + `_FILE`, `--passphrase-file`, `key_provider.file_path`, `storage.encryption.dek_path` / `salt_path`, `server.*.tls.key_file` | Own every secret and key file by root or by the server's user, never by another account: whoever owns the file can replace the KEK, master password, wrapped DEK or TLS key, so the server refuses any other owner at boot and names the uid (#3393, #3410). The passphrase and KEK files are refused outright; the DEK, salt and TLS key follow `security.enable_file_permission_check` (refuse when it is on, warn in the ADR-112 upgrade grace or when it is off). |
| Key-set integrity | `keyset.manifest.json` next to `storage.encryption.dek_path` | Leave it alone and keep it with the key files: every start compares each key file with the hash the manifest records and refuses a set mixed from different generations (#2900). Run every key operation (`rotate`, `rotate-kek`, `migrate-provider`, `restore`) with the same `keyorix-server` version as the server, and never rotate with an N-1 admin binary ([UPGRADING.md](../UPGRADING.md#6za-the-key-set-manifest-first-start-adopts-your-key-files-2900)): an N-1 admin binary does not update the manifest (or the PostgreSQL DEK epoch), and the next start refuses the keys it wrote. Alert on the `encryption.keyset_manifest_adopted` and `encryption.keyset_rotation_finished` audit events outside an upgrade or a known interrupted rotation. The hashes are unkeyed: this guards against accidents, not against someone who can write the key directory. |
| DEK rotation has no revert | `keyorix-server admin encryption rotate` | Take `keyorix-server admin backup --output <archive> --config ./keyorix.yaml` off the host first: there is **no command that reverses a DEK rotation**. The two ways out are to **roll forward** (finish the rotation, copy the new key set, `keyset.manifest.json` included, to every host, or rotate again) or to **restore the pre-rotation backup** (`keyorix-server admin restore --input <archive> --overwrite-existing --replace-existing-data --config ./keyorix.yaml`, plus `--allow-rollback` if it refuses an archive behind the host's audit trail), which loses every write made since the backup. Never rotate with an N-1 admin binary. The procedure and the failure table are in [the key rotation runbook](../operator/key-rotation-runbook.md#6-rollback). |
| Shamir split custody | `storage.encryption.key_provider.type: shamir`, `.shamir_share_files`/`.shamir_share_env`, `.shamir_commitment` | If splitting KEK custody across people/systems, always set `shamir_commitment` (from `keyorix-server admin encryption shamir-split`'s own output) — without it, reconstruction is checked only by a forgeable 4-byte magic value. |

## 3. Recovery key custody

`keyorix-server admin recover-admin` (ADR-108 §B.2, `security.recover_admin`)
is a two-factor break-glass: it requires **both** host access **and** a
separately-held recovery key. This buys real security only if the key is
actually kept separately:

- **Store the recovery key offline, apart from the host** — a password
  manager, a sealed envelope, an HSM-backed secrets vault. If it lives on the
  same host (a file, an env var read at deploy time), the two-factor design
  collapses to one factor, which is exactly the keyless-mode risk profile
  without the mode being explicitly enabled.
- **Rotate the recovery key after any personnel change** with access to it —
  an operational control, not something the code enforces for you.
- **Do not enable keyless mode** in any environment other than a lab/demo. It
  deliberately collapses "host access" into "admin access," which is precisely
  what the default (required) mode exists to prevent.
- **On a file-based KEK install, say so to anyone relying on this control**:
  the recovery key protects the admin *account* from someone who is not you —
  it does not protect *secrets* from host root, which already holds the KEK
  material. Only a KMS/HSM-backed KEK (§2) makes the recovery key meaningfully
  add security against a host-compromise actor specifically.

## 4. Authentication hardening

| Setting | Key | Recommendation |
|---|---|---|
| MFA mandate | `security.require_mfa` | On by default (`true`). Do not set it to `false`; if a blanket mandate is not feasible yet, scope to sensitive projects only via the per-project override (ADR-037). TOTP and WebAuthn/passkeys both satisfy it, but passkeys are server API only and off by default (`webauthn.enabled`; no web or CLI sign-in ceremony yet), so TOTP is the factor a user can complete today. |
| Password policy | `password_policy.{min_length,require_uppercase,require_lowercase,require_digit,require_special,reject_personal_info,reject_common_passwords,history_count,max_age_days}` | Set explicitly rather than relying on defaults — a partial block only overrides the rules it names, so specify every rule you care about. Conservative baseline: 16-char minimum, full complexity, common-password rejection, and a non-zero history count. |
| Login lockout | `security.login_lockout.{max_attempts,window,base_cooldown,max_cooldown}` | On by default (`insecure_disable_login_lockout: false`, deprecated alias: `disabled`); tune `max_attempts`/`window` down for a higher-security posture. This is a per-account control, distinct from and complementary to per-IP rate limiting — keep both enabled, since a distributed guess against one account evades a per-IP limiter alone. |
| Rate limiting | `server.http.ratelimit.{enabled,requests_per_second,burst}`, `server.grpc.ratelimit.*` | On by default (HTTP 50 requests/s, burst 100; gRPC 25 requests/s, burst 50, per user or machine id, per replica, authenticated requests only). Keep it on; tune burst/rate to observed legitimate traffic before an incident forces a rushed change. `enabled: false` removes the per-principal budget and the posture report counts it as a deviation. See [rate-limits-and-lockout.md](threat-models/rate-limits-and-lockout.md) RL-4. |
| Session/PAT tokens | issued via the API; PAT scoping is per-token, ADR-042 | Scope every automation PAT to the narrowest permission allowlist and, where the automation is single-project, a `ProjectScope` — a leaked unscoped PAT has the owner's full blast radius, a scoped one doesn't. |

## 5. Audit and monitoring

| Setting | Key | Recommendation |
|---|---|---|
| Checkpoint signing | `audit_checkpoints.{insecure_disable_audit_checkpoints,schedule}` (deprecated alias: `disabled`) | Leave enabled (the default whenever an encryption signing key is available) — this is what makes tail-truncation and genesis re-seed detectable, not just row-level tampering. Only set `insecure_disable_audit_checkpoints: true` with a documented reason. |
| External RFC 3161 anchoring | `audit.checkpoint_notary.{enabled,url,ca_cert_path}` | Opt-in; enable for the strongest guarantee against a host-admin-level adversary — this is the one check needing no shared secret and no trust in this host, since it's a third-party TSA. Set `ca_cert_path` — without it, anchoring still records tokens but verification fails closed on every check, since an untrusted issuer must not be trusted. |
| Offline-verify default anchor | `audit.offline_anchor_path` | Point at a signed checkpoint export (`admin audit export-checkpoint`'s output) held on write-once media, so `verify-audit`'s `--anchor` doesn't have to be remembered on every run — an explicit `--anchor` flag still overrides this when both are set. |
| Offline verification | `keyorix-server admin verify-audit` | Run on a schedule (nightly), append `--json` output to an off-box log — this *is* the operationalized external anchor `design-b4-offline-audit-verify.md` describes. Without `--db`/`--pg-dsn` it verifies the configured database and takes the exclusive admin lock, so it refuses while the server runs; for a live server verify a detached copy (`--db <sqlite copy>` or `--pg-dsn <replica or restored DSN>`), which takes no lock. |
| SIEM forwarding | `audit.siem.{enabled,provider,endpoint,token or KEYORIX_SIEM_TOKEN,spool_dir}` | Enable for any regulated deployment — `spool_dir` gives a durable on-disk backlog so a SIEM outage doesn't silently lose the off-box audit copy. Use `KEYORIX_SIEM_TOKEN` rather than the inline `token` key so the credential isn't checked into a config file. |
| SIEM endpoint transport | `audit.siem.{insecure_allow_private_network_siem_target,insecure_allow_plaintext_siem_transport}` (deprecated aliases: `allow_private_network_target`, `allow_insecure_transport`) | Leave both `false` (the default) unless the SIEM collector is genuinely on a private network / self-signed — each opt-out is independently logged; don't flip one to work around the other's check. |
| What to monitor | anomaly-detection alerts, `GET /api/v1/audit/retention` | Watch built-in brute-force/unusual-access alerts, and periodically check `meets_nis2_12_month` / `coverage_days` on the retention endpoint as a durable evidence figure for an auditor, not just an internal metric. |
| Audit commit durability | `storage.database.audit_durability` (`strict` \| `standard`) | PostgreSQL defaults to `standard`; SQLite defaults to `strict` and accepts `standard` only when set explicitly (`EffectiveAuditDurability` in `internal/config/config_storage.go`). Set `strict` if every disclosed secret must have an audit record that survives power loss. See §5a. |
| Secret-read auditing | `storage.database.insecure_audit_skip_reads` | Leave `false` (the default). `true` stops auditing successful secret reads entirely. See §5b. |

### 5a. Audit durability levels

`storage.database.audit_durability` (ADR-112 Amendment 3; spec:
[`../specs/fast-audit-mode.md`](../specs/fast-audit-mode.md)) chooses whether
the audit commit waits for the disk sync. It can only be set in the config
file; no API, CLI flag or environment variable can change it. At both levels
the audit row is written and committed **before** the secret is returned, and
a failed audit write fails the request.

| | `strict` | `standard` (PostgreSQL default) |
|---|---|---|
| Before the secret is returned | audit row committed **and synced to disk** | audit row committed; the disk sync is not awaited |
| Audit write fails | request fails | request fails |
| Server process crash (`kill -9`, OOM, panic) | loses nothing | loses nothing |
| OS crash, power loss, PostgreSQL crash | loses nothing | PostgreSQL: up to ~600 ms (3 × `wal_writer_delay`) of audit entries, as a tail. SQLite: up to about `audit_sync_interval` (default 500 ms) of read-audit rows, as a tail |
| Hash chain after a crash | intact | intact: a lost tail, never a gap or a fork |
| Backends | PostgreSQL, SQLite (the SQLite default) | PostgreSQL (default); SQLite opt-in, read audits only (below) |

Non-audit writes (secret writes, revocations, rotations) commit durably at both
levels: `standard` relaxes only the audit transaction's own commit
(`SET LOCAL synchronous_commit = off`).

**Defaults.** PostgreSQL: `standard` (allowed: `standard`, `strict`). SQLite:
`strict` (allowed: `strict`, `standard`). On SQLite, `standard` is narrower than
on PostgreSQL (ADR-112 Amendment 7): only batches made up entirely of successful
secret-value read audits commit on one dedicated connection opened with
`synchronous=NORMAL`. Every secret mutation and every mutation's audit row stays
on the shared `synchronous=FULL` pool. A server process crash loses nothing. An
OS crash or power loss can lose a tail of read-audit rows committed since the
last disk sync, never a gap or fork in the chain and never a committed
mutation.

SQLite has no background WAL writer of its own, so Keyorix runs one (ADR-112
Amendment 8, Decision 1): while read-audit rows are waiting for a sync, a
background task fsyncs the database's `-wal` file at most every
`storage.database.audit_sync_interval` (default `500ms`, allowed `10ms` to
`5s`). That bounds the loss window to about one interval plus one fsync, in
line with PostgreSQL's ~600 ms. An idle database does no sync work, and a
mutation or any other audit row synced in the meantime clears the wait. A
clean shutdown runs one last sync. The task holds no lock a request waits
for.

| Loss window at `standard` on an OS crash or power loss | |
|---|---|
| PostgreSQL | up to ~600 ms of audit entries (the WAL writer, 3 × `wal_writer_delay`) |
| SQLite | up to about `audit_sync_interval` (default 500 ms) of successful read-audit rows; mutations and their audit rows lose nothing |

If the sync fails, the server logs an `ERROR` line, counts it
(`keyorix_audit_wal_sync_failures_total`, `security.audit_sync.failures_total`
in `GET /api/v1/system/info`) and retries at the next interval; no audit row is
dropped or reordered. After three failures in a row it **fails closed to
`strict`** until restart: every audit commit then waits for its own disk sync,
so a disk that cannot sync fails requests instead of widening the window, and
`security.audit_sync.failed_closed_to_strict` reads `true`.

```yaml
storage:
  type: sqlite
  database:
    audit_durability: standard
    audit_sync_interval: 500ms   # only valid here: SQLite and standard
```

`audit_sync_interval` refuses to start on PostgreSQL and on SQLite `strict`,
where nothing would read it. The power-loss behaviour rests on SQLite's WAL
design and a simulated power cut (the `-wal` file cut at its last fsync); a
real power-cut test is pending.

**Choose `strict`** when your compliance position rests on "every disclosed
secret has an audit record that survives power loss" (DORA, NIS2, ENS evidence
of access), or when the host's power and write cache are not under your
control (a laptop, a bare consumer SSD, a desktop VM):

```yaml
storage:
  database:
    audit_durability: strict
```

`standard` is reasonable where losing the host's volatile write cache is not a
realistic event: a UPS that shuts the host down cleanly, a RAID controller with
a healthy battery- or flash-backed write cache, or replicated cloud block
storage (EBS, GCP PD, Azure managed disks).

**How you can tell which level is in effect.**

- one `INFO` line in the server log at every start, for example
  `audit durability: standard (PostgreSQL default; committed before every
  disclosure; up to ~600 ms of entries can be lost to an OS crash or power
  loss; set audit_durability: strict to wait for the disk sync)`;
- `keyorix-server admin validate` prints `Audit durability: <level> (...)`, and
  `admin validate --posture` lists it as an informational line. Neither level
  is a posture deviation;
- `GET /api/v1/system/info` reports `security.audit_durability`, and on
  SQLite `standard` also `security.audit_sync` (interval, pending, syncs,
  failures, `failed_closed_to_strict`);
- a level change between two starts is recorded in the hash chain by the
  start-to-start settings diff (`security.posture_setting_changed`, old and
  new value), and so is a change of the effective `audit_sync_interval`.

**Deprecated alias.** `storage.database.insecure_audit_skip_durable_sync` still
works for one minor release: `true` means `standard`, `false` means `strict`.
It logs a deprecation line at start-up; setting both keys to conflicting levels
refuses to start.

### 5b. `insecure_audit_skip_reads`: successful secret reads unaudited

`storage.database.insecure_audit_skip_reads: true` (ADR-112 Amendment 4) stops
**successful secret-value reads** from writing an audit row or an access-log
row. This applies on every path: REST, gRPC, render, copy, federated connector
reads, and the CLI, k8s sync, MCP and operator clients through the API. These
are still audited:

- secret create, update, rotate and delete;
- permission, role, share and policy changes;
- authentication and its failures;
- denied reads, native and federated (see below);
- admin and break-glass actions;
- configuration and key operations.

**What you give up.** Nothing records who read which secret, or when. Read
history, read counts, usage and billing read counts, the access-log export and
anomaly detection all go blind to reads. Max-reads limits still apply.

**Denied reads stay audited, so probing still leaves a trace.** At both
settings, a refused read writes a `secret.read` row with `success=false`,
`outcome=denied` and a `reason=` class: `forbidden`, `not_found`,
`outside_schedule`, `expired`, `suspended`, `max_reads_exhausted`,
`classification_gate` or `mfa_required`. A read that breaks is recorded as
`internal_error` with `outcome=failed`. This covers REST, gRPC, render, copy,
environment copy and clone; federated denials are `connect.secret_read`
rows as before. A burst is aggregated per principal, reason, path and target:
the first refusal is written at once, then one summary row per 60-second
window carries the count. A `forbidden` and a `not_found` row look the same to
the caller (no secret or project column); `audit.read` holders see the reason
and, in the row's diff, which secret it was.

**How loud it is.** Every start logs `WARNING: storage.database.insecure_audit_skip_reads
is in effect (true; ...) — secret reads are NOT audited ...` and writes an
`admin.audit_reads_skipped_at_startup` audit event. A change in the value
between two starts is audited by the settings diff. `admin validate` and
`admin validate --posture` report it as a deviation.
`GET /api/v1/system/info` reports `security.audit_reads_skipped: true`, and
the web UI shows a persistent banner.

It is set in the config file only (no environment variable, API or CLI flag).
Rows that are still written follow
`audit_durability` as usual.

### 5c. Suspending a secret while the audit log refuses writes

Suspending a secret (without clearing synced copies) blocks reads at once and is
never blocked or delayed by the audit log. Its `secret.suspended` audit row is
still never silently lost. The suspension and a record of the owed row commit
together (table `pending_audit_events`). If the audit log then refuses the row:

- the server logs a `SECURITY: audit event "secret.suspended" could not be written
  ... queued for backfill` line with the actor, secret and reason;
- `GET /api/v1/system/info` reports `security.audit_owed` (`pending`, and
  `failures_since_start` for this process) to `system.write` callers;
- the web UI shows a warning bar to those callers while `pending` is above 0;
- the `audit_owed_backfill` job (every minute, one replica at a time) writes the
  row, exactly once, as soon as the audit log accepts writes again. The row is
  dated when it is written, and its description says when the suspension happened.
- `keyorix_audit_owed_oldest_pending_age_seconds` (authenticated scheduler-metrics
  endpoint) is the age of the oldest owed row, so a row that is stuck rather than
  delayed is visible: the shipped alerts warn above 1 hour and go critical above
  24 hours (`deploy/observability/`, `docs/operator/break-glass-runbook.md`).

A suspend that also clears synced copies is different: it is refused (nothing
changes) when its audit row cannot be written. See `docs/k8s-operator.md`.

### 5d. Break-glass while the audit log refuses writes

Break-glass activation must work during an incident and must never be unrecorded
(ADR-112 Amendment 6). When the audit log refuses an activation's rows, the
activation, its role grant and owed records of those rows (`pending_audit_events`)
commit together instead, marked **degraded**: it expires after
`break_glass.degraded_ttl` (default 15m, never longer than a normal activation),
is logged at ERROR, counted in `keyorix_breakglass_degraded_activations_total`,
notified to the project's admins, shown in `security.break_glass_degraded` and a
red web banner, and must be reviewed at once. The same backfill writes its rows
with their **original** times and marks it settled; `verify-audit` reports
unsettled ones and answers INDETERMINATE. If even the owed records cannot be
written, nothing is granted (503 `BreakGlassUnrecordable`) and the way back in is
the offline `recover-admin`. Alert on the metric: someone making the audit log
refuse writes on purpose to self-elevate quietly gets a short, loud, owed
activation instead. Runbook: `docs/operator/break-glass-runbook.md`.

## 6. Backup and key-material custody

`keyorix-server admin backup`/`admin restore` (ADR-108 §B3) is the supported
mechanism on both SQLite and Postgres installs — see
[`../AIRGAP_RUNBOOK.md`](../AIRGAP_RUNBOOK.md) for the full drill procedure.
On SQLite the command needs the database to itself (stop the server first); on
Postgres it reads a single `REPEATABLE READ` snapshot beside the live server by
default, or takes the exclusive lock with `--exclusive`
([`../SELF_HOSTING.md`](../SELF_HOSTING.md) §5). A manual `pg_dump` remains an
option there, but it does not bundle the key-material files.

- **A complete backup is the database plus every encryption key-material
  file, bundled into one archive** (`admin backup --output <path>`) — neither
  alone is useful (§2). On SQLite the command takes the exclusive database lock
  every other `admin` subcommand does, so it refuses to run alongside a live
  server rather than risk a torn snapshot; on Postgres it reads one
  `REPEATABLE READ` snapshot and, if the key files change while it runs, fails
  and leaves no archive. The archive manifest is HMAC-signed, and restore
  checks the signature before writing anything.
- **`--output` must not already exist** — each backup is a distinct,
  timestamped artifact by construction, not something a schedule can
  accidentally overwrite.
- **A database upgraded in place from v0.95.x is refused until the new server
  has started once** (both backends): until then a notification channel's
  webhook URL is only in the plaintext legacy column, and the backup would
  silently drop it, so `admin backup` fails with "start the server once to
  finish the upgrade migrations, then back up" and leaves no archive
  (`server/admin/backup_legacy_url_guard.go`;
  [`../operator/upgrade-rollback.md`](../operator/upgrade-rollback.md) §3).
- **Restore key files as a whole set, never one at a time** — `admin restore`
  installs every key file from one archive and records a new key-set manifest;
  a single file copied in from another backup is refused at the next start
  ("does not match the key-set manifest"). A restore interrupted between its
  file installs leaves its restore journal behind, and the server refuses to
  start until `admin restore --recover` resolves it; if the journal itself is
  lost, the half-installed set is refused as not matching the key-set manifest,
  so neither case boots into a decrypt failure.
- **Move the archive OFF this host** — a backup that never leaves the machine
  it was taken on protects against nothing that machine itself could lose.
- **Export a checkpoint anchor too, held separately from the backup archive**
  (`admin audit export-checkpoint --output <path>`) — the archive's signed
  manifest catches a tampered or corrupted archive, but not a host admin who
  rewrites history before taking the backup; an anchor held outside this host
  is what actually constrains a host admin who holds both the database and its
  checkpoint signing key (`../AIRGAP_RUNBOOK.md` "Exporting an audit-chain anchor").
  Unlike the backup, the anchor export (and `admin verify-audit`) needs the
  database to itself **on PostgreSQL too**: beside a running server it is
  refused, so schedule it in a maintenance window with the server stopped.
- **Record `KEYORIX_MASTER_PASSWORD` (or the file/fd/stdin passphrase)
  separately from both** — required to derive the KEK that unwraps the
  backed-up DEK, and losing it makes an otherwise-perfect backup pair useless.
- **Treat a backup pair plus the passphrase, for a file-KEK install, as
  equivalent to a stolen host** — see `threat-model.md` §5.3. Restrict backup
  storage access accordingly; a backup bucket with looser access control than
  the production host defeats the KMS/HSM decision in §2.
- **Test restore, not just backup, as a drill** — `admin restore` runs
  `admin verify-audit` automatically and fails (non-zero exit) if the chain
  reports BROKEN, but an untested restore procedure can still surface
  operational surprises (wrong config, wrong key-file paths) that are best
  found in a drill, not an actual incident. Restore into an **empty** target
  (a fresh directory, or an empty PostgreSQL database); that is the supported
  flow and the one the drill script exercises. Into a PostgreSQL database that
  already has tables, `admin restore` is refused (`target Postgres database
  already has 80 table(s) -- restore refuses to overwrite it`).
  `--overwrite-existing` alone gets past that only for an empty schema (an
  interrupted restore's leftovers): over tables that hold data it refuses
  (`the restore target database holds data`) and changes nothing. With
  `--overwrite-existing --replace-existing-data` the load transaction empties
  the target's tables itself, loads the archive and replaces the key files, so
  every row written since the backup is gone. `--overwrite-existing` moves existing key files and
  a SQLite database file aside (`<path>.pre-restore-<timestamp>`) rather than
  truncating them. Only a v0.96.x binary does not empty the tables: it stops on
  a duplicate key, and the database must be dropped and recreated first
  ([`../SELF_HOSTING.md`](../SELF_HOSTING.md) §5,
  [`../operator/upgrade-rollback.md`](../operator/upgrade-rollback.md)).

## 7. Process and host hardening

- **Disable swap** on the node/container runtime running the server
  (Kubernetes' default already does this) — this is now the durable control
  against decrypted secret memory surviving in swap, replacing the removed
  in-process `mlockall` (ADR-100). Skipping this leaves the exact gap
  `mlockall` originally existed to close. On a systemd install, swap off or
  encrypted swap, and how to check it with `swapon --show`:
  [`../SECURITY.md`](../SECURITY.md#host-swap-control).
- **Core dump suppression is automatic and unconditional** (`RLIMIT_CORE=0`,
  ADR-098) — no configuration needed, and no way to disable it from
  application config. An external supervisor that explicitly raises
  `LimitCORE=`/`ulimit -c` before exec-ing the process is outside this
  control's reach; don't do that in a production unit file.
- **Host access is database access.** The `keyorix` CLI is REST-only and has no
  local-database mode (ADR-108 Decision A, see `threat-model.md` §5.2), so it is
  subject to authorization, audit and rate limits like any client.
  `keyorix-server admin ...` (ADR-108) runs on the server host with the database
  and key files, so restrict shell access to the server host to the people you
  would trust with a raw database connection and the key material.

## 8. Kubernetes delivery (operator / sync agent / ESO)

- **Default to single-namespace scope** for the operator (ADR-076) — only opt
  into bounded-multi-namespace or cluster-wide watch if the deployment
  genuinely spans namespaces the operator needs to manage. A broader scope is
  a proportionally broader RBAC surface if the operator's ServiceAccount is
  ever compromised.
- **Scope the machine-identity token** backing whichever delivery mechanism
  you use (operator, sync agent, ESO) to exactly the projects/environments it
  needs to read — the same PAT/machine-identity scoping principle as §4.
- **Leave `networkPolicy.enabled` at its default (`true`)** on all three
  charts (`keyorix`, `keyorix-operator`, `keyorix-k8s-sync`) — it scopes
  ingress to the server/bundled-Postgres pods to same-namespace traffic only;
  without it every pod in the cluster that can route to the Service can reach
  them. The web UI's own ingress is deliberately left unrestricted (it's the
  intended public entry point).
- **`networkPolicy.egress.enabled` also defaults to `true`** — without it,
  every pod has always had unrestricted egress (any destination the cluster
  network permits, including cloud metadata endpoints), independent of the
  ingress restriction above. `web` and `postgresql` get a fully static,
  known egress surface for free (web only calls the server; postgresql never
  calls out). `server`'s real egress surface is not static — SSO/OIDC/SAML
  IdPs, webhook sinks, and rotation-target backends (Vault/AWS/Azure/GCP)
  are admin-configured destinations the chart can't know ahead of time — so
  **populate `networkPolicy.egress.extraRules`** with those destinations
  yourself; it is empty by default, and an empty allowlist here means
  egress restriction is providing zero defense-in-depth on the one pod
  whose destinations actually matter. A NetworkPolicy egress drop looks like
  a hung/timed-out call to the feature it's blocking, not a clear error, so
  populate this before relying on it, not after something breaks.

## 9. Connectors, rotation targets, and external secret stores

- **Set per-connector `allowed_refs`** — an operator-configured allowlist is
  the outer boundary regardless of any caller's RBAC grant; don't rely on RBAC
  alone to bound which external paths a connector can reach.
- **Keep dynamic-secret targets on verified TLS** — with
  `dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport` off (the default), every
  dynamic-secret `admin_dsn` must verify the target's certificate: MongoDB and Redis TLS without
  `tlsInsecure` / `skip_verify`, PostgreSQL `sslmode=verify-full` (`verify-ca` only with an installed root certificate), MySQL
  `tls=true`. A project admin cannot turn verification off in the DSN; the decision is read from
  the parsed driver settings. Turning the flag on applies to every backend at once and is logged
  (WARNING per connection) and audited (`dynamic_secret.config_insecure_transport`,
  `dynamic_lease.insecure_transport`). Upgrade window for PostgreSQL/MySQL configs stored before
  #4374: [UPGRADING.md §6zt](../UPGRADING.md#6zt-postgresql-and-mysql-dynamic-secret-admin_dsns-must-verify-the-server-certificate).
- **The MySQL wire guard covers TLS targets too** — `netutil.MySQLGuardDialerTLS` refuses
  an oversized or truncated result-set header on plaintext and on TLS connections alike
  (`tls=true`, `tls=skip-verify`, and `tls=preferred` when the server offers TLS). The
  driver cannot be hooked above its own TLS layer, so Keyorix ends the driver's TLS session
  inside the process, verifies the server with the DSN's own TLS settings on a second
  session, and inspects the plaintext between them; the server sees one ordinary TLS
  client. Upstream [go-sql-driver/mysql#1866](https://github.com/go-sql-driver/mysql/issues/1866)
  (the driver sizing its column slice from the announced count) is still open, so the
  guard remains the protection until the pin includes it. It bounds what the driver
  allocates from a reply head, not every malformed reply: a reply that still makes the
  client library fail is contained (the dynamic-secret engine or rotation executor returns
  an error that names the backend and the operation and none of the reply, and the details
  go to the redacted server log). Verified TLS is still what keeps an interceptor out
  of the conversation; the guard limits what a hostile server can do to Keyorix.
- **Do not weaken the SSRF/link-local guard** — there is no supported
  configuration key to disable `internal/netutil`'s SSRF checks on connector/
  dynamic-secret/DSN-driven calls; if a legitimate target trips it (e.g. a
  genuinely intended private-network destination), that is a signal to
  re-examine the target, not to look for a bypass.

## 10. Supply chain and updates

- **Verify release artifacts before deploying them.** The `keyorix-server`
  image and `charts/keyorix` OCI chart publish to `ghcr.io`; pull with `helm
  pull` against the specific OCI reference (not the GitHub packages API, which
  does not reliably enumerate OCI-chart artifacts) and check the digest
  against what you expect.
- **Verify the release files themselves** (checksums, cosign signature, SBOMs,
  provenance) with the steps in
  [verifying-releases.md](../operator/verifying-releases.md). The release
  v0.97.0 binaries carry **no** update-signing public key
  (issue [#4889](https://github.com/keyorixhq/keyorix/issues/4889), closed on
  `main` by a build change: `make release` now refuses to build without key
  files in `deploy/trust/`, and none is committed there yet, so no release
  carries the keys today), so that guide, not a signed bundle, is how you
  establish what you downloaded.
- **For air-gapped installs, verify update bundles**
  (`keyorix bundle verify`) before `import` — this is the offline equivalent
  of image-digest verification, and skipping it defeats the entire point of a
  signed bundle. The check is against an `ed25519` public key compiled into the
  `keyorix` binary at build time; there is no flag or environment variable that
  supplies a key at run time. The published v0.97.0 binaries embed none, so
  `keyorix bundle verify` refuses every bundle there (`no trusted keys configured
  for purpose (update)`). To use it you build the CLI yourself with the key you
  trust (the `<key-id>=<base64 public key>` value `keyorix trust keygen` prints),
  and keep that binary for as long as you verify bundles with that key. From the
  v0.97.0 source, `make build-cli TRUST_UPDATE_KEYS=...` does **not** embed the
  key (the v0.97.0 Makefile never passes it to the CLI build, so you would get a
  binary that still trusts no key). Build it directly instead:
  `cd cli && GOWORK=off go build -ldflags "-X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64=<key-id>=<base64 public key>" -o keyorix .`.
  `make build-cli TRUST_UPDATE_KEYS=...` works only from a checkout that contains
  the fix (#4890: `main` after 2026-12-01 and the first release after v0.97.0).
  Caveat (2026-12-02): see [embedded-keys-caveat.md](embedded-keys-caveat.md).
  <!-- EMBEDDED-KEY-CAVEAT -->
- **Pin a release tag, not `latest`**, in production
  (`docker-compose.yml` image tags) — `latest` makes an upgrade
  non-reproducible and complicates rollback.

## 11. What this guide does not cover

Network segmentation and firewalling, host OS patching cadence, PostgreSQL's
own hardening (connection limits, `pg_hba.conf`, encryption-at-rest for the
volume itself), and physical/facility security remain entirely the operator's
responsibility — see `architecture.md` §9 for the full list of what's
deployment-owned rather than an application-layer control.
