# ADR-108: Split Keyorix into a thin network CLI and a server with offline `admin` subcommands

**Status:** Implemented (conformance pass 2026-09-28 — see table below; two known gaps tracked, neither blocking). It builds on ADR-083 (remote storage is a client mode only) and ADR-107 (CLI over the human-facing API, Proposed). **Companion ADR:** server-side decoupling of `internal/core` from connectors and backends is a separate decision in `ADR-109 (`docs/adr-109-core-depends-on-interfaces.md`)`. It is not a prerequisite for this ADR, and this ADR is not a prerequisite for it. Both are sequenced in (Keyorix planning notes, claude/2026-09-23-refactor-program-plan-cli-server-split.md).

## Conformance (2026-09-28)

Each decision below is checked against the code and test that prove it today, not
re-derived from the plan. Method: `go list -deps` dependency-graph checks (not source
grep, so an indirect import can't hide), the tests actually run, and live PR/issue
history for anything claimed "decided" or "tracked."

| Decision | Code | Test | Status |
|---|---|---|---|
| A1. Thin CLI is its own Go module; cannot import core/storage/config/SDKs | `cli/go.mod` (no dependency on the main module); `cli/internal/depguard` | `TestNoServerOrCloudSDKDependencies` — walks the real `go list -deps` graph, not a source grep | **Implemented** |
| A2. REST-only transport, generated request/response types | `cli/internal/apiclient/{types,client}.gen.go`, generated from `server/http/handlers/openapi.yaml` (`cli/Makefile`'s `client` target); zero `google.golang.org/grpc` in the module's dependency graph | `cli/internal/depguard` (transitively — a gRPC import would need a route through one of the guarded prefixes or a direct add, neither present); `go list -deps` verified grpc-free | **Implemented** |
| A3. No local database mode | `internal/storage` is a forbidden import prefix in `depguard`; `go list -deps` shows no gorm/sqlite/pq driver in the module | Same `TestNoServerOrCloudSDKDependencies` | **Implemented** |
| B1. `admin` subcommands for a server that can't start (diagnose, repair, migrate) | `server/admin/diagnose.go` (diagnose), `server/admin/validate.go --fix` + `init.go --overwrite-existing` (repair — no single subcommand literally named "repair"; the capability is split across these two), `server/admin/migrate.go` (migrate, reuses the server's own boot-time migration code) | Package test suite (`server/admin/*_test.go`) | **Implemented** (repair realized as two flags/subcommands, not one — a documented mapping, not a gap) |
| B2. `recover-admin` for a fully-locked-out install | `server/admin/recover_admin.go`, `recover_admin_logic.go` | `recover_admin_test.go`, incl. `TestPerformRecoverAdmin_OTPActuallyLogsIn` — the proving test for a real found-and-fixed defect (`recover-admin-empty-hash-lockout-001`, `docs/security-closures.d/`): the empty-password-hash recovery path could never actually log back in | **Implemented, with 1 known gap** (see below) |
| Decision 2. recover-admin requires a recovery key by default; keyless mode is explicit opt-in; every use is audited and notifies admins | `internal/recoverykey`, `server/admin/recovery_key.go` (`admin recovery-key rotate`), `security.recover_admin.keyless_mode` config field, `server/main.go`'s startup WARNING + `admin.keyless_mode_enabled_at_startup` audit event on every boot with keyless mode on | `TestAdminRecoveryKey_GenerateThenRotate_SQLite`/`_Postgres`, `TestAdminRecoveryKey_ConcurrentRotateRefusesWhileLockHeld` | **Implemented, with 1 known gap**: `docs/design-b2-recover-admin.md`'s own §"Shown once, at install" specifies the key is "generated during first-run bootstrap, same moment `GenerateBootstrapToken` already exists" — the shipped implementation instead requires an explicit, separate `admin recovery-key rotate` run (its own doc even calls out "an install that predates this feature" as a normal case, not an edge case). Until this PR, that manual step also wasn't documented anywhere in `docs/SELF_HOSTING.md` — a real install could go into production with `recover-admin` permanently non-functional (no key ever generated) with no signal. Fixed the documentation gap in this PR (SELF_HOSTING.md §2 now calls out the step explicitly). **Answered by Amendment 1 below** (Accepted 2026-12-09: a terminal-only key ceremony at install). The original question was whether to also change server bootstrap to auto-generate the key (matching the original design) — recommend keeping it a manual, now-documented step, since auto-printing a security-critical one-time secret during an unattended `docker compose up -d` risks it being lost with no attached TTY to read it from; a docs-first fix is lower-risk than a startup-behavior change. |
| B3. Consistent offline backup/restore, version-skipping upgrades, SQLite→PostgreSQL move, KEK re-encryption sweep | `server/admin/backup.go`/`restore.go` (v1, SQLite-only, `VACUUM INTO`, #2099, merged); `server/admin/encryption.go`'s `rotate-kek` (KEK re-encryption); GORM `AutoMigrate`'s purely-additive schema design makes "version-skipping" implicit, not a separate feature (`docs/SELF_HOSTING.md` §6) | `backup_restore_test.go`, `backup_restore_integration_test.go`, `backup_restore_fuzz_test.go` | **Implemented for backup/restore (SQLite) and KEK re-encryption. SQLite→PostgreSQL move not yet implemented** — `docs/design-b3-backup-v2.md` (PR #2100, merged, Status: Decided) is the complete, already-decided design for a backend-neutral archive format that closes this exact gap ("by construction, the SQLite → Postgres move ADR-108 already named as a sibling requirement — not a separate feature, the same mechanism"); implementation hasn't started (only a related security fix, PR #2233, is in flight). Not a product-decision gap — the design is already decided — but a real, not-yet-built feature. Sizing (HMAC-authenticated manifests, a Postgres `REPEATABLE READ` snapshot mechanism, a new archive format) puts it well beyond this conformance pass's scope; tracked via its own design doc, needs its own implementation PR(s). |
| B4. Offline audit-chain verification, no running server or trust in it | `server/admin/audit_verify.go` (`admin verify-audit`), `internal/auditverify` package (independent hash-chain re-derivation, direct DB access) | `internal/auditverify`: `differential_test.go`, `tamper_exhaustive_test.go`, `rowdecode_fuzz_test.go`, `postgres_test.go`, `anchor_bundle_test.go`/`_fuzz_test.go`, `dependency_guard_test.go` (proves independence from `internal/storage/store`) | **Implemented** |
| C. Remove the `/system` storage-proxy tier and `RemoteStorage` | `internal/storage/store/remote_*.go` fully deleted; zero `/system` proxy handlers remain in `server/http/handlers` | `TestNoNewRemoteStorageImportersOutsideAllowlist` (`internal/storage/store`, empty allowlist) | **Implemented** — see SESSION-D item D2 for the accompanying stale-comment sweep |
| Decision 1. REST only for the CLI transport | Same as A2 | Same as A2 | **Implemented** |
| Decision 3. Tiered CLI/server version skew (same major: warn; newer CLI/missing route: clear error; different major or below floor: refuse) | removed | removed | **Replaced by Amendment 2 (2026-12-25)**: the server sends its API epoch on every response, the CLI only informs, `minimum_cli_version` is gone |

## Context (measured 2026-09-23 on main)

| Binary | Size | Links `internal/core` | Cloud-SDK packages linked |
|---|---|---|---|
| `keyorix` (CLI, repo root `main`) | 65 MB | yes | 90 |
| `server` | 97 MB | yes | 99 |
| `keyorix-mcp`, `keyorix-k8s-sync` | small | no | 0 |

- The CLI embeds the whole server stack: core, storage, and every AWS/Azure/GCP SDK. 45 CLI files import core. It works in two modes:
  - **local:** it opens the SQLite DB itself, which makes it a second server that bypasses the API's authorization, audit and rate limits;
  - **remote:** it calls `RemoteStorage`, which uses the `/system` storage-proxy tier on the server.
- The `/system` proxy tier has to re-implement the authorization of each human-facing route. It is where the 2026-09-21/23 authority findings came from (11 proxy routes, F5/F6). Per ADR-102, `system.write` reaches 148 routes.
- Coupling finding (already fixed by #2004): `internal/config` imported `internal/connect` only for the list of connector type names, which pulled every cloud SDK into config, into i18n, and into everything that translates an error. The list is now in a leaf package, and a guard test keeps it that way. The CLI still links core directly, and core imports the connectors, so the client stays heavy until this split.

## Decision (proposed)

**A. Thin network CLI (`keyorix`).**
- It lives in its own Go module (its own `go.mod`), so it cannot import core, storage, `internal/config` server code or any SDK. The compiler enforces the boundary.
- It talks to the server only through the public REST API (or gRPC). Its request and response types are generated from the OpenAPI/proto definitions (ADR-106).
- It has no local database mode.

**B. `keyorix-server admin …` subcommands for operations that must not, or cannot, go through the network API.** These need shell access on the server host plus the DB and key files; owning the host is the authority.
1. Server cannot start: migration failure, broken config, KEK unavailable, crash-corrupted DB. Covers diagnose, repair and migrate.
2. Everyone locked out: recover an admin account (lost password or MFA, last admin deactivated). This must never be a network endpoint, because that would be a built-in auth bypass. Every use is written to the audit chain, and the command prints what it did.
3. Operations that need the database to themselves: consistent offline backup and restore, version-skipping upgrades (air-gapped customers), the SQLite → PostgreSQL move, a full KEK re-encryption sweep.
4. Independent audit verification: check the tamper-evident audit chain from the DB file, without trusting the running server. This is a compliance deliverable for regulated customers.

These are subcommands of the server binary rather than a third binary, because the server binary already links core and storage. Keycloak's `kc.sh export/import` and GitLab's host-side rake tasks use the same pattern.

**C. Remove the `/system` storage-proxy tier and `RemoteStorage`** once nothing calls them. This is ADR-083's deferred work and ADR-107's goal. It also settles most of ADR-102's `system.write` question by removing the surface.

**Out of scope:** server-side decoupling (core depending on interfaces instead of connector SDKs, lean build tags). That is the companion ADR. This ADR removes the SDKs from the *client*; the companion ADR removes them from builds of the *server* that don't need them.

## Why

- **Security:** it removes the proxy tier, a whole bug class and a large authorization surface. The CLI cannot bypass the API. Break-glass needs host access and is audited.
- **Air-gapped and regulated environments:**
  - offline backup, restore, upgrade and recovery without a running API;
  - offline audit-chain verification for auditors;
  - a smaller client to ship and certify, with an SBOM that lists no cloud SDKs.
- **Size:** CLI from 65 MB to an estimated 10–15 MB (not measured). Server size is the companion ADR's concern.
- **Maintainability and fuzzing:** the local-vs-remote conformance suites, the `/system` handlers and the parity fuzzers that exist only because of them all go away. The CLI's request/response parsing becomes a small, fast fuzz target.

## Consequences and risks

- **Breaking change:** "CLI opens the DB directly" is removed, and those operations move to `keyorix-server admin`. Acceptable at prototype stage; release notes and migration docs are needed.
- **API gaps:** any CLI command with no REST equivalent needs one first. The inventory decides the order.
- **Two modules in one repo:** CI must build and test both, and version skew between CLI and server needs a compatibility rule (the CLI checks the server's API version and warns or refuses).

## Order of work (separate PRs, one program)

1. Inventory: every CLI command → the REST route it would call, the gaps, and the operations for B.
2. New CLI module with a dependency guard in CI. Move commands group by group: secrets, projects, users, then the rest.
3. `keyorix-server admin` subcommands for B1–B4. Each gets its own tests; recover-admin gets an adversarial review.
4. Delete the `/system` proxy tier and `RemoteStorage`, plus their tests and parity fuzzers. Update the ledger and closures.
5. Then the companion decoupling ADR (see the program plan).

## Decisions on the open questions (Andrei, 2026-09-23)

1. **Transport: REST only for the CLI.** The human-facing REST API carries the full authorization model, audit and rate limiting. One transport means one test surface and no CLI-level REST↔gRPC parity problem, and plain HTTPS works through enterprise proxies and TLS inspection. gRPC stays for machine clients (SDKs, k8s-sync, services). The CLI's client is generated from the canonical API definition (ADR-106), so it cannot drift.
2. **recover-admin requires a recovery key by default.**
   - Generated at install and shown once. Split M-of-N (Shamir) is a later enterprise option.
   - Every use writes to the audit chain and notifies all admins.
   - A keyless host-only mode exists only when explicitly configured, for labs and demos.
   - Rationale: separation of duties. Host root should not automatically become Keyorix admin (an insider-threat control for NIS2/DORA). This matters most when the KEK is in a KMS or HSM; if the KEK file sits on the host, root already has everything, and the docs say so plainly.
3. **CLI/server version skew is tiered.** *(Replaced by Amendment 2, 2026-12-25: the CLI never refuses because of a version.)* The server advertises its API version and a minimum supported CLI version.
   - Same major version: allowed. An older CLI warns ("upgrade available"). A newer CLI calling an endpoint the server doesn't have gets a clear "server too old for this command" error, not a 404.
   - Different major version, or a CLI below the server's minimum: refused. The minimum lets us force upgrades after a CLI-side security fix.

## Amendment 1 (2026-12-09, ACCEPTED — Andrei, 2026-12-09 09:11): the recovery key is created at install, on a terminal only

**Status:** Accepted (Andrei, 2026-12-09 09:11: a plaintext file only when the operator explicitly asks for one; `rotate` without a terminal refuses unless `--recovery-key-file` or `--recipient` is given). Written as an ADR before implementation. **What is on main today (status 2026-12-29, checked against the code), by task:** merged are T1 (the key ceremony step, `runRecoveryKeyCeremony`), T2 (the recovery sheet writer) and T3 (the QR render) in #5354, plus the UTC timestamp fix in #5365; T4 (the no-terminal rule, `--recovery-key-file`, the mutual exclusion: `runRotateRecoveryKey` and `runRecoveryKeyUnattended` in `server/admin/recovery_key.go` and `server/admin/recovery_key_unattended.go`; `TestRotateUnattended_NoDestination_Refused`, `TestRotateUnattended_ConflictingFlags_Refused`, `TestRotateCeremony_NotRunWithoutTerminalOutput`); T5 (the container and pod rule: `refuseContainerLocalDestination`, #5384, and the ceremony's no-key-on-screen rule in a container); T8 (drills, the air-gap proof and journeys read the key from a `--recovery-key-file` sheet: `rotate_recovery_key` in `scripts/drills/lib.sh`, `rotateRecoveryKey` in `scripts/e2e/journeys/journey16_golden_path_test.go`); T9 (the docsdrift guard that keeps the storage lines in the code and in the docs equal: `TestRecoveryKeyStorageText_DocsEqualCode`); and T10 (the docs and the Helm NOTES step: `QUICK_START.md`, `docs/SELF_HOSTING.md`, `docs/operator/j5-lost-admin.md`, `deploy/helm/keyorix/templates/NOTES.txt`, `deploy/helm_notes_recovery_test.go`); and T6 (the key id in diagnose, `/system/info`, the audit text and the status line: `diagnoseRecoveryKey`, `core.RecoveryKeyStatus.KeyID`, `storeRecoveryKeyRecord`; `TestDiagnoseRecoveryKey_ShowsKeyID`, `TestGetRecoveryKeyStatus_KeyID`, `TestMakeSystemInfoHandler_RecoveryKeyID_AdminOnly`, `TestRecoveryKeyAudit_NamesKeyID_NeverKeyOrVerifier`) and T7 (the ceremony and `--recovery-key-file` / `--recipient` inside `admin init` and `admin migrate`: `installRecoveryKey` in `server/admin/recovery_key.go`; `TestInstallRecoveryKey_*`) (RECOVERY-KEY-T6T7-1). **Nothing in T1-T10 is left unmerged.** Every rule below that depends on one of those tasks says so. It closes the open point in the conformance table above (Decision 2, "NEEDS ANDREI": auto-generate at install or keep the manual step). Andrei asked for a Vault-style first run on 2026-12-09: a warning, then a check that the operator stored the key. It keeps the decisions of 2026-09-28 and 2026-12-09 (LEFTOVERS-SEP-1 A5): the key is never auto-generated into a log, state or environment, `admin recovery-key rotate` stays, the startup warning while no key exists stays, every `recover-admin` use is audited and alerted, encrypted output (`--recipient`) stays, and the Shamir split stays deferred. **It reverses one rule, on purpose:** a file is now written, but only at the operator's explicit request (`s` on the key screen, or `--recovery-key-file`), never automatically. This **replaces** the current rule that the command never writes the plaintext key to a file (the help text of `rotateRecoveryKeyCmd` in `server/admin/recovery_key.go`, and the refusal at the top of `runRotateRecoveryKey`, `--output requires --recipient: --output never writes the plaintext key to a file`; enforced by `TestAdminRecoveryKey_OutputWithoutRecipient_Refused` in `server/admin_recovery_key_integration_test.go`). The sheet written on the terminal at the operator's request (`s`) exists on main (T2), and so does `--recovery-key-file` on `admin recovery-key rotate` (T4); on `admin init` and `admin migrate` (T7, RECOVERY-KEY-T6T7-1). Andrei's approval of this amendment is the approval of that change (his 2026-12-09 01:14 request: save to a file). It follows the cognitive-load budget of ADR-130: one screen, one choice, one check.

### What happens today (main at 2026-12-29; code cited by function name, not by line)

- `admin init` (SQLite, database step) and `admin migrate` create the first key once the schema exists (T7, merged): on a terminal they run the key ceremony, with `--recovery-key-file` or `--recipient` they deliver the key there first and store it after, and a key already present is never replaced (`installRecoveryKey` in `server/admin/recovery_key.go`). Without a terminal and without either flag they create no key, and `printInitNextSteps` in `server/admin/init.go` (and `migrate`) names `admin recovery-key rotate` with those flags as the next step. The operator can still skip it: the server starts normally and `warnIfRecoveryKeyMissing` (`server/startup_audit_events.go`) logs `WARNING: no recovery key is configured` on every start. `diagnoseRecoveryKey` (`server/admin/diagnose.go`) prints `[WARN] recovery key not configured`, `collectSSOOnlyAdminPosture` (`server/admin/posture.go`) mentions it, and `/system/info` shows it to global admins (the `RecoveryKey` field in `server/http/handlers/system.go`).
- `admin recovery-key rotate` (`runRotateRecoveryKey` in `server/admin/recovery_key.go`) runs the key ceremony (`runRecoveryKeyCeremony`, T1-T3, #5354) only when stdin and stdout are both terminals and `--recipient` is absent. There the verifier is written after the typed check.
- In every other case `rotate` no longer prints the key (T4, merged). With neither `--recovery-key-file` nor `--recipient` and no terminal on stdin and stdout, it refuses before reading the config or generating a key (`recovery-key rotate: no terminal, so the key would land in a log or a pipe. ...`). With `--recovery-key-file` it delivers the key to the 0600 sheet first, then stores the verifier and the audit row in one transaction, and removes the sheet again if the store fails; with `--recipient` it delivers the age-encrypted key first (`runRecoveryKeyUnattended`). The two destinations are mutually exclusive, and `--output` still needs `--recipient`. In a container or pod the destination must be an absolute path on a volume that outlives it (`refuseContainerLocalDestination`). What was fixed: until FABLE-INFOSEC-LEAK-1 A-1 (2026-12-26) the verifier was written first and the plaintext key printed to stdout whatever stdout was; redirected or piped, the key landed in a file, a CI log, an AI assistant's transcript, or, through `docker compose run`, the container log driver, and a lost screen or a closed stdout left a working key nobody held. What remains: a `kill -9` or power loss between the delivery and the store leaves a file holding a key that was never activated (documented on `runRecoveryKeyUnattended`).
- Storage gets only `SHA-256(normalised key)` in `recovery_key_records` (`recoverykey.Hash`). The audit row holds the generation and the key id (T6, merged), never the key or the whole verifier. Neither the log file nor the environment ever sees the key, and the Helm chart and compose files never touch it.

### Decision

The recovery key is created by one shared step, the **key ceremony**. Both `admin init` and `admin recovery-key rotate` run it. The ceremony runs only when stdin and stdout are both terminals (the rule `runAdminInit` in `server/admin/init.go` already uses). Its order of operations is fixed:

1. Take the exclusive admin lock and read the existing record (as `rotate` does today).
2. Generate the key in memory. Nothing is written yet, so the old key (if any) still works.
3. Show the key screen below. The operator may save a printable recovery sheet to a file (one or more copies), or show a QR code.
4. The operator chooses **continue**. The key and QR code are erased from the screen and, where the terminal supports it, from the scrollback (best effort, and the screen says so).
5. **Typed check:** the operator types one randomly chosen 5-character group of the key, read from their stored copy. Up to 3 tries.
6. Only then is the verifier written, in one write that replaces the old one, with the audit event and admin notification as today.

Where it runs:

- **`admin init` on a terminal:** the last step of init, after the config and database steps, when the database already has its schema. On SQLite, init creates the full schema today (`recovery_key_records` included), so the ceremony runs there. On PostgreSQL, init leaves the database alone, so init prints the next step instead, and **`admin migrate` on a terminal** runs the ceremony right after it creates the schema, when no key exists yet.
- **`admin recovery-key rotate` on a terminal:** the same ceremony (merged, T1-T3), which replaced the plain print.
- **An existing key:** a repeat `init` or `migrate` never creates a new one. It prints `Recovery key: configured (generation N, key id RK-XXXXXXXX). To replace it: keyorix-server admin recovery-key rotate`.

#### The key screen (exact text)

```
Admin recovery key   key id RK-5AAD42E4, generation 1

  AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF
  GGGGG-HHHHH-JJJJJ-KKKKK-LL

If every admin is locked out, this key and access to this host restore one
(keyorix-server admin recover-admin). It is shown once and cannot be shown
again: Keyorix keeps only a fingerprint of it.

Keep it:
  - offline and apart from this server: your organisation's password manager, or a sealed paper copy in a safe
  - air-gapped site: removable media in a safe, two copies in different places
  - never in the database backup, git, CI, environment variables, images, or inside this Keyorix

  s  save a printable recovery sheet to a file (for example a USB stick)
  q  show a QR code (scan it with your password manager, not a phone camera app)
  c  continue: I have stored the key
>
```

The four `Keep it` lines are the storage rules, and the docs use the same text (`docs/SELF_HOSTING.md`, `QUICK_START.md`, `docs/operator/j5-lost-admin.md`). `RK-5AAD42E4` and the key are placeholders.

- **`s`** asks `Save the recovery sheet to (not inside <data directory>): ` and suggests `keyorix-recovery-RK-5AAD42E4.txt`. On success: `Saved <path> (0600). Read it back: matches.` Then the menu returns, so a second copy can go to a second medium.
- **`q`** prints the QR code under the key (on demand, so the default screen stays short) and returns to the menu.
- **`c`** erases the screen and asks for the check:

```
Check: type group 7 of the key from your stored copy (5 characters): 
```

- **Right:** `Recovery key stored (key id RK-5AAD42E4, generation 1). recover-admin can now be used on this host.` On a local-KEK-file install, one more line: `This key does not protect your secrets from host root; it protects your admin account from anyone who is not you.` (`docs/design-b2-recover-admin.md`).
- **Wrong:** `That is not group 7. 2 tries left.`

The **key id** is `RK-` followed by the first 8 hex characters of the stored verifier, upper case. It reveals 32 bits of a SHA-256 of a 260-bit key, which gives nothing usable. Because it derives from what the server stores, `admin diagnose`, `/system/info` (global admins only) and the audit event show the same id (T6), so a sheet can be matched to a server without the key.

#### Saving to a file

- **The path is the operator's choice.** The ceremony refuses:
  - a path inside the server's data directories: the config file's directory, the SQLite database's directory, the key directory (`dek_path`/`salt_path`), the TLS, secrets, log and backup directories. Paths are compared after resolving symlinks.
  - an existing file: created with `O_CREAT|O_EXCL|O_NOFOLLOW`, never overwritten.
  - anything that is not a regular file: FIFO, device or socket.
- **The file is written with mode 0600, synced, closed, then read back and compared** with the key in memory before the menu returns. A mismatch or read error deletes the file and says so.
- **Every file written in a run that does not end in a stored key is deleted** (Ctrl-C, failed check, storage error), and each path is printed. If a delete fails, the message is `Destroy <path>: it holds a key that was never activated.`

#### The recovery sheet (plain text, UTF-8, no PDF dependency)

```
KEYORIX ADMIN RECOVERY SHEET
============================
Instance:   keyorix.example.com (host keyorix-01, config /etc/keyorix/keyorix.yaml)
Key id:     RK-5AAD42E4 (generation 1)
Created:    2026-12-09 01:20 UTC, by host user "ops" (uid 1001)

Recovery key:
  AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF
  GGGGG-HHHHH-JJJJJ-KKKKK-LL

<QR code of the key, Unicode block characters>

Use: keyorix-server admin recover-admin --user <admin> --recovery-key -
     (the key is read from stdin; never pass it as an argument)
A key with a higher generation replaces this one: destroy this sheet then.

Keep it:
  - offline and apart from this server: your organisation's password manager, or a sealed paper copy in a safe
  - air-gapped site: removable media in a safe, two copies in different places
  - never in the database backup, git, CI, environment variables, images, or inside this Keyorix

Stored by: ________________________  Date: ____________  Signature: ________________________
```

`Instance` is the first configured server name (`webauthn.rp_id`, else the first TLS DNS name), else the host name, then the host name and config path. The local-KEK-file line is added on such installs.

#### QR code

- **Payload:** the normalised key only, 52 characters with no dashes and no URI scheme. That fits QR alphanumeric mode at version 3 with error correction M (capacity 61). The code is 29×29 modules and prints in 37 columns by 19 lines with half-block characters.
- **Library:** `github.com/boombuler/barcode` v1.1.1 (MIT). It is already a direct requirement in `go.mod` and is already linked into `keyorix-server` through `github.com/pquerna/otp` (checked with `go version -m`). No new dependency, and no change for the air-gapped build. Rendering to the terminal is a small local function.

#### Not offered, on purpose

- **No direct printing.** The print spooler (CUPS) keeps a copy of the job in its spool directory and job history on this host, outside the operator's control. To print, the operator copies the sheet to another machine.
- **No clipboard copy.** Other applications, clipboard managers and synced clipboards can read the clipboard, and it survives the session.
- **The key is never an argument, an environment variable or a log line.** `recover-admin` keeps reading it from stdin.

#### Without a terminal (compose, Helm, CI, air-gapped image builds)

- **The key is never printed.** **Enforced** for `admin init` and `admin migrate` as well since T7 (`TestInstallRecoveryKey_NoTerminal_NoKeyAndNextStep`, `TestInstallRecoveryKey_RecoveryKeyFile`, `TestInstallRecoveryKey_Recipient`); the interactive screen inside them is the same `runRecoveryKeyCeremony` as `rotate`'s and is pending an e2e VM run on a real pty. A command that would create a key without a terminal either refuses or writes it only to a file the operator names:
  - *Status 2026-12-26 (FABLE-INFOSEC-LEAK-1 A-1):* `rotate` without a terminal no longer prints the key; with neither `--recovery-key-file` nor `--recipient` it refuses (`runRotateRecoveryKey` in `server/admin/recovery_key.go`; `TestRotateUnattended_NoDestination_Refused`, `TestRotateCeremony_NotRunWithoutTerminalOutput`).
  - `admin init` without a terminal never creates a key. It prints the next step, and the startup warning stays until a key exists.
  - **`--recovery-key-file <path>`** on `admin init`, `admin migrate` and `admin recovery-key rotate`: the same file rules and the same sheet as `s` above (outside the data directory, 0600, never overwritten, read back). Stdout gets only `Recovery key stored (key id RK-..., generation N). Recovery sheet: <path>`. A typed check is not possible without a terminal; the read-back is the check.
  - `--recipient` (age-encrypted output) stays as today, and so does `--output`: `--output` still requires `--recipient`, so it writes only the age-encrypted key, never the plaintext. `--recovery-key-file` is the only flag that writes the plaintext key. The two are mutually exclusive: `--recovery-key-file` together with `--recipient` or `--output` is refused with exit code 1, before any key is generated: `recovery-key rotate: --recovery-key-file writes the plaintext key to a sheet, --recipient and --output write it age-encrypted. Use one of them.` `--output` without `--recipient` is still refused as today, with the message reworded to point at `--recovery-key-file`.
  - `admin recovery-key rotate` without a terminal and with neither flag refuses with exit code 1: `recovery-key rotate: no terminal, so the key would land in a log or a pipe. Run it on a terminal, or add --recovery-key-file <path> (a 0600 file outside the data directory) or --recipient <age1pq1...>.` This is today's behaviour (T4, merged): scripts that captured the key from stdout moved to `--recovery-key-file`.
- **Why a file, and not "refuse and keep the manual path" only:** automated and air-gapped installs (compose entrypoints, image builds, the drills and journeys) need a way to create a key without a person at a terminal. A named 0600 file outside the data directory is the one channel the operator chooses and controls. Refusing outright would push those installs back to scraping stdout, the channel this amendment closes.
- **Containers and Kubernetes pods are treated as "no private screen".** The output of a container's main process goes to the container log driver even with `-t` (`docker compose run`, a `kubectl run -it` pod). When the process runs in a container or pod (the existing `runningInContainer` check, extended to count Kubernetes pods), the ceremony never shows the key or QR code on screen. It shows the key id, the storage rules and the `s` save prompt, requires at least one saved sheet (on a bind-mounted removable medium), and asks the typed check against that sheet. The Helm chart and compose files do not create keys. Their first start keeps today's startup warning, and the docs give the per-platform command.

#### Failure cases

| Case | Result |
|---|---|
| Ctrl-C, SIGTERM or SIGHUP before the typed check passes | No verifier written: the old key (or no key) stays. Sheets written in this run are deleted, and the paths are printed. Exit code 130. |
| Terminal closed (stdin EOF or I/O error) | Same as Ctrl-C. Exit code 1. |
| Wrong group 3 times | `Not confirmed. Nothing was changed: no recovery key was stored, and the previous key, if any, still works. Run keyorix-server admin recovery-key rotate to start again.` Sheets from this run deleted. Exit code 1. |
| No input for 15 minutes at any prompt | Same as Ctrl-C, with `Timed out after 15 minutes; nothing was changed.` (The admin lock is held during the ceremony, so the server cannot start meanwhile; the timeout bounds that.) |
| Save path inside the data directory, existing, not a regular file, or unwritable | The ceremony says which, and asks again. Nothing is written. |
| Read-back mismatch | The file is deleted, the error is shown, and the ceremony asks again. |
| Storage write fails after a correct check | `NOT stored: the key you saved is not valid. Destroy it.` Sheets from this run are deleted. The old key still works. Exit code 1. |
| Repeat `admin init` or `admin migrate` with a key present | No new key, one status line (above). |
| Repeat with no key, no terminal | No key, next-step line, and the startup warning continues. |
| Two ceremonies at once | The second refuses on the admin lock, as `rotate` does today. |

#### Claims and the checks that will prove them (implementation PR)

| Claim | Check |
|---|---|
| The key never reaches a non-terminal stdout or stderr | Run the command with pipes for stdout and stderr; assert neither contains the key in any form, dashed or normalised. |
| No verifier is written before the check passes | Abort at each prompt (EOF, wrong group ×3, signal); assert `recovery_key_records` is unchanged. |
| The sheet is never written inside the data directory, never overwrites, and is 0600 | A table test over each data directory, a symlink into one, an existing file, a FIFO; plus a mode check. |
| The sheet and the screen use the docs' storage text | A docsdrift test comparing the four `Keep it` lines in the code with `docs/SELF_HOSTING.md`, `QUICK_START.md` and `docs/operator/j5-lost-admin.md`. Done (T9): `TestRecoveryKeyStorageText_DocsEqualCode` and `TestRecoveryKeyStorageText_RedOnAnEditedLine` in `internal/docsdrift`, which also check the ADR's two blocks. |
| The "never writes the plaintext key to a file" rule is replaced on purpose, not dropped by accident, and `--recovery-key-file` cannot be combined with the encrypted flags | The implementation PR rewrites `TestAdminRecoveryKey_OutputWithoutRecipient_Refused` and the help text of `rotateRecoveryKeyCmd` and the error in `runRotateRecoveryKey` (`server/admin/recovery_key.go`) (the plaintext-file refusal is gone for `--recovery-key-file`; `--output` without `--recipient` is still refused), and adds a test that `--recovery-key-file` together with `--recipient` (and with `--output`) is refused before any key is generated. |
| No new module for the QR code | `go.mod` diff and a `go version -m` check in the PR body. |
| In a container or pod the key is not shown | Pin `runningInContainer` to true; assert the screen has no key. |

## Amendment 2 (2026-12-25, ACCEPTED — Andrei, 2026-12-25): the server decides security, the CLI version only informs

**Status:** Accepted (Andrei, 2026-12-25). It replaces Decision 3 above ("CLI/server version skew is tiered") and decision D1 of the 2026-12 infosec upgrade review, which had proposed running the existing check on every command. There are no customers yet, so the breaking change (a removed setting, a removed response field) is accepted.

### What changes

1. **Security never depends on the CLI version.** A CLI release with a defect is answered on the server, by revoking the tokens that release could have leaked or misused (`keyorix pat revoke`, session revocation, `machine token revoke`), not by refusing old clients. The version a client reports is information for people, never a reason to allow or refuse a request.
2. **The server sends its REST API epoch on every response.** The `Keyorix-Api-Version` header carries `internal/version.APIVersion` on every HTTP answer, including 401, 403, 404, 429 and 5xx, set by one middleware (`server/middleware/api_version.go`) at the head of the chain. The number was already public on the unauthenticated `GET /api/v1/version`; no build version or commit is sent.
3. **The CLI reads the header in one place and never blocks.** The HTTP transport every API client is built on (`cli/internal/apiclient`, behind all three trust modes of `newAPIClient`: system roots, a CA file, a pinned CA) compares the header with the epoch the CLI was built for. On a difference it prints one line to stderr, at most once per run, naming the side to update, and the command goes on. stdout stays clean for `--json`, `--quiet` and pipes. A server that sends no header is treated as an older server and said so once. The extra `GET /api/v1/version` before each command (`apiClientWithSkewCheck`) is removed; `status` and `doctor` still report both versions.
4. **A route the server does not have gets its own error.** When the server answers with its router's own "no such route" (404 `{"error":"NotFound","message":"not found"}`, an older release's plain-text `404 page not found`, or a 405 for a method the route lacks), the CLI says that the server does not know this command and which side to update. A handler's "secret not found" and the deliberate 403 for both "missing" and "not allowed" (ADR-096) are left alone, because the decision is made from the exact body the router sends.
5. **`minimum_cli_version` is removed** from the config, from `GET /api/v1/version`, from `openapi.yaml` and the generated clients, from `doctor` and from the docs. A config file that still sets it is refused at start-up with a message naming the key and what to do (the removed-settings list in `internal/config/insecure_settings_aliases.go`).

### Why

- The old check ran inside the client it was meant to constrain. A client that is defective or hostile does not run it, so it protected nothing that the server did not already protect.
- It was also not run where it mattered: 17 command files built their client through `newAPIClient` directly and never reached `apiClientWithSkewCheck` (every `secret` subcommand, `pat`, `rbac`, `machine`, `share`, `mfa`, `rotation`, `dynamic-secret`, `breakglass`, `change-password`, `logout`, among others), so the floor covered a minority of commands.
- A floor value that was not exactly `MAJOR.MINOR.PATCH` (for example `"1.2"`) failed to parse and silently switched the whole floor off, with no warning on either side.
- Every command paid for an extra request to learn something the server can say in a header of the answer it sends anyway.

### Alternatives rejected

- **Run the existing check on every command** (the infosec review's D1). It closes the coverage gap, but the check still runs in the client, so it still protects nothing against the client it judges, and it adds a request to every command.
- **Refusal by the server** (the server rejects requests whose `User-Agent` or a version header is below a floor). Any client can send any version string, so the refusal is not a security boundary; it only breaks honest old clients and scripts. Token revocation is the control that actually removes access.

### When to reopen

Only when a customer asks for a server-side refusal of old clients (for example for a compliance rule that names client versions). Reopening means a new ADR amendment; it does not bring back the client-side floor.

### Conformance

| Rule | Code | Test |
|---|---|---|
| The header is on every response, errors included | `server/middleware/api_version.go`, registered first in `server/http/router.go` | `TestAPIVersionHeader_OnEveryResponse` (`server/middleware`), `TestRouter_APIVersionHeaderOnErrorAnswers` (`server/http`) |
| The CLI reads it in one transport, for all three trust modes, prints at most one stderr line and never refuses | `cli/internal/apiclient/version_signal.go` | `TestVersionSignal_*` (`cli/internal/apiclient`), `TestNewAPIClient_AllTrustModesCarryVersionSignal` (`cli/cmd`), `TestEveryHTTPClientUsesHardenedTransport` (`cli/internal/apiclient`) |
| Equal, higher, lower and absent epochs leave exit code and stdout unchanged | — | `TestJourney_CLIVersionSignal` (`scripts/e2e/journeys`, real CLI binary against a real server) |
| A missing route is told apart from a missing object | `cli/internal/apiclient/route_missing.go` | `TestRouteMissing_*` (`cli/internal/apiclient`) |

Ledger row: `ADR-108-D3-VERSION-SIGNAL-INFORMS-ONLY` (replaces `ADR-108-D3-CLI-SERVER-VERSION-SKEW-TIERED`).
