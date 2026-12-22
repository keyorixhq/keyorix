# KTAMPERDESIGN1: closing the emptied-metadata plaintext-row path (class a). PRIVATE design report

- Tree: `6f01f3d77f` (branch `design/ktamper1-class-a`, clean). Written 2026-12-22, 16:28 to 17:40 CET, unattended.
- Report: `/mnt/data/wave8/out/KTAMPERDESIGN1-REPORT.md`. A copy is committed at `.scratch/REPORT.md`. Test sketches and probes are in `/mnt/data/wave8/out/KTAMPERDESIGN1/` (sha256 values are in the appendix).
- **Reading of the task (stated because nobody can answer questions):**
  - "Encryption configured" means the core has a secret-value encryptor wired: `c.secretValueEncryptor != nil`. That holds exactly when `storage.encryption.enabled: true`, because the server refuses to start in the "enabled but not wired" state (`server/wire_encryption.go:20-22`).
  - The attacker can write to the database and nothing else. They cannot touch the key directory, the config file or the process.
- **Production code was not changed.** A green proof was run in a throwaway detached worktree, which has been removed. `git status` is clean.

## Conclusion and recommendation

**Recommended: Option D.** It has three parts:
1. **A:** with an encryptor wired, `decryptVersionValue` refuses a row that carries the plaintext marker.
2. **A one-time conversion run by the operator** (an offline `admin encryption` subcommand) re-encrypts legitimate legacy plaintext rows.
3. **An optional config-file escape hatch** (option B, with the flag kept in the config file) for installs that cannot convert at once.

**Why, in one sentence:** the only legitimate source of plaintext rows on an encrypted install is releases up to v0.87.4, and those rows can be re-encrypted once, under the operator's control. After that, "encryption on implies no plaintext secret rows" can be enforced at the single read chokepoint, and that closes the forgery with no new on-disk format.

What the evidence shows:
- **The candidate is real and live** (CANDIDATE / HARDENING; it needs write access to the database). With encryption on, a store writer who empties `encryption_metadata` (NULL, `''`, `{}` or `null`) and sets `encrypted_value` gets exactly those bytes back from `GetSecretValue`.
  - Red test: 3 of 3 runs failed on this tree (output in §5).
  - Live callers: HTTP `server/http/handlers/secrets_crud.go:368,569` and gRPC `server/grpc/services/secret_service.go:241` → `GetSecretValue[Resolved]` → `readVersionValue` (`internal/core/versions.go:515`) → `decryptVersionValue` (`internal/core/versions.go:536`) → `internal/core/secret_value_crypto.go:70-71`.
- **The 3-line read-path change turns the red test green** (sketch patch in the report dir).
  - In all of `internal/core`, run in three chunks under the patch, the only test that fails is `TestSecretValue_PlaintextRowStillReadable`. That test pins the deliberate design, so it must be replaced by an owner decision, not adjusted.
  - Backup round-trip, upgrade-snapshot and encryption-wiring tests stay green.
- **Do not copy the existing notification-channel backfill pattern.** That backfill runs on every boot, so a planted row would be laundered into a real encrypted row at the next restart. I proved this for that sibling table (new finding, §3D).
- **Second new finding, a DEFECT:** on an install that still has legacy plaintext secret rows, the DEK rotation sweep aborts. Such an install cannot rotate its DEK today (3 of 3 runs, §2).

## 1. Where the marker is read and decided, and who writes empty metadata

### Decision point (one place)

- `versionMetadataStatus` is at `internal/core/secret_value_crypto.go:119-145`. It returns plaintext for:
  - `len==0` (NULL and `''` both read back as nil or empty: `internal/storage/models/json.go:16,24-26`);
  - exactly `{}` (`:123`);
  - any JSON with no `algorithm` field that decodes to a map with no fields, which includes `null` and `{ }` (`:140-144`).
- Its only caller is `decryptVersionValue`, at `secret_value_crypto.go:69`. The plaintext branch at `:70-71` returns `version.EncryptedValue` as it is stored. It does this **before** the check for a wired encryptor (`:80`), so it never needs a key.

### Every caller of `decryptVersionValue`

All of them get the same behaviour, so one fix covers them all:

| caller | file:line |
|---|---|
| value read (`readVersionValue`, reached from `GetSecretValue`, `GetSecretValueResolved` and the version reads) | `internal/core/versions.go:536` |
| rollback | `internal/core/versions.go:478` |
| update, comparing against the current value | `internal/core/secrets.go:821` |
| render | `internal/core/secret_render.go:249` |
| certificate inspection | `internal/core/certificate.go:90` |
| certificate expiry | `internal/core/certificate_expiry.go:103` |

**Rollback launders a planted value today.** `RollbackSecret` decrypts the old row and rotates its value back in as a **new encrypted** version (`versions.go:478-485`). So a planted plaintext-marker row on an old version becomes a genuine encrypted current version as soon as someone rolls back to it.

### Writers of `secret_versions` rows

Methods: a background Explore pass, then my own checks of the items marked (verified).

| writer | file:line | can it write empty metadata? |
|---|---|---|
| `storeSecretVersion`, the single core writer: `"{}"` when `encryptVersionValue` returns nil metadata, i.e. no encryptor (verified) | `internal/core/secrets_versions.go:30-46` (`:35-37`); `secret_value_crypto.go:41-43` | only with encryption off |
| Create (also used by CopySecret, CloneEnvironment and CopyEnvironmentSecrets) | `internal/core/secrets.go:326` | only with encryption off |
| Update, via `updateSecretWithNewVersion` | `internal/core/secrets.go:581`; `secrets_versions.go:189` | only with encryption off |
| Rotate, rollback, auto-rotation, bulk rotate, via `storeNextSecretVersion` | `internal/core/secrets.go:869`; `secrets_versions.go:125,128` | only with encryption off |
| Import from Vault/AWS/Azure/GCP: goes through the HTTP API, then `CreateSecret` | `migrate/internal/target/target.go:157-167` | same as Create |
| Storage write: does not look at metadata; only checks the size (verified) | `internal/storage/store/local_secrets.go:1635-1647` | passes through whatever it is given |
| DEK rotation sweep: always writes a full envelope (verified) | `internal/encryption/sweep.go:231-234` | no |
| Backup restore: inserts archive rows verbatim (verified) | `internal/backupfmt/loader.go:209` | **reproduces whatever the archive holds**, including legacy rows |
| release-QA scale generator: random bytes, NULL metadata (verified) | `scripts/release-qa/scalegen/main.go:109` | **yes**, on any install |
| migration scale generator: `{"scalegen":true}`, which reads as *ambiguous* and fails closed | `scripts/migrate/scalegen/main.go:211` | no |
| Schema migrations: AutoMigrate and indexes only | `internal/storage/migrate_secrets.go`; `factory.go:1135` | no row writes |
| Recycle-bin restore, sharing, bulk delete and rename | — | write no versions |
| Dynamic secrets (`internal/dynamic`) | — | never touch `secret_versions` |
| Remote storage / ADR-049 client | deleted (#2162, per the comment at `internal/storage/models/models.go:239`) | none |
| Site replica (ADR-122): no `secret_versions` writer found by the Explore pass; not traced by hand | — | see LEFTOVERS |
| Test helpers: `internal/testhelper/rbac_test_helper.go:116` (core with no encryptor); `storagetest/mock_secret.go:224` and `hook_secret.go:17` pass rows through; about 40 `_test.go` files set metadata literally | — | yes (tests only) |

The restore archive is protected by an HMAC over the manifest, under a derived key (`internal/backupfmt/manifest_sign.go:27-73`). Restore is therefore a carrier for existing rows, not a forgery channel for someone without the key.

**Gap noted, not a defect today:** several cores are built without `SetSecretValueEncryptor`:
- `server/admin/audit_accept_loss.go:291`
- `server/admin/audit_repair_row.go:252`
- `server/admin/posture.go:115,815`
- `internal/encryptionops/audit_transition.go:44`

None of them writes secrets (checked by grep only). If one ever did, it would write `{}` on an encrypted install without any warning. The read-side rule in option A would make that visible.

## 2. Supported paths from released versions, and the upgrade story

- **Releases up to v0.87.4 wrote plaintext rows even with encryption enabled.**
  - Commit `abdc67cbd9` ("encrypt secret values at rest (fail-closed) (#878)", 2026-07-10) says values "were written to secret_versions.encrypted_value as raw plaintext — on both the server and CLI" despite `storage.encryption.enabled`.
  - The pre-fix `storeSecretVersion` wrote `EncryptedValue: value, EncryptionMetadata: "{}"` (`git show abdc67cbd9 -- internal/core/secrets_versions.go`).
  - `git tag --contains abdc67cbd9`: the first release with the fix is **v0.88.0**. `--no-contains` ends at v0.87.4.
  - **So every install that ran v0.87.4 or earlier with encryption on and then upgraded hop by hop still holds those versions as `{}` plaintext rows.** Nothing ever rewrites old versions; only new versions are encrypted.
- **No upgrade step re-encrypts them.**
  - `upgrade-aad` covers only the auth tables (`internal/encryptionops/dek.go:539-548`, `internal/encryption/service_rotation.go:432`).
  - The DEK sweep does not handle plaintext rows; it aborts on them (below).
  - `docs/UPGRADING.md`, `CHANGELOG.md` and `docs/operator/known-limitations.md` have no note on plaintext secret versions. Known-limitations covers only the notification-channel equivalent (`known-limitations.md:118-139`).
  - The supported upgrade path is one minor version per hop (`docs/UPGRADING.md:75`), so a v0.87 install upgrades through v0.88 … v0.97 with the rows untouched.
- **Upgrade fixtures do not cover this.** All six SQLite snapshots (v0.91.0 to v0.96.3) and the PostgreSQL ones were written with `Enabled: true` on releases that already have #878 (`internal/storage/testdata/upgrade-snapshots/README.md`). Every `secret_versions` row in them is an envelope; I checked the v0.96.3 rows, which all start with `{"data":`. No fixture holds a pre-v0.88 plaintext row.
- **DEFECT (new, 3 of 3 runs):** `sweepSecretVersions` deserializes every non-empty value as an envelope and ignores the metadata.
  - On a legacy `{}` row it fails with `failed to deserialize secret_version id=2: … invalid character 'l' …`.
  - `SweepAllTables` passes that error up, so `admin encryption rotate` (and its dry-run preview, `service_rotation.go:338`) cannot complete on such an install.
  - Probe: `ktamper_sweep_plaintext_probe_test.go.txt`.
  - The same failure was found and fixed for notification channels (`internal/encryption/sweep_notification_channel_test.go:1-12`), but not for secret versions.
  - Side effect for detection: today, `rotate --dry-run` failing with this message is a usable test for "this install has legacy plaintext rows".
- **With encryption turned off, plaintext rows are the normal state** and the marker is legitimate:
  - every write is `{}` (`secrets_versions.go:35-37`);
  - the docs call this "acceptable only for local development" (`docs/CONFIGURATION.md:1115-1116`);
  - a store writer can set any value there anyway, so there is nothing to protect.

  An install that later **turns encryption on** keeps all its earlier rows as `{}` plaintext forever (readable, and unrotatable per the DEFECT above). That is the second legitimate source of mixed installs.

## 3. Options

Every option needs a store writer to be stopped from choosing a value. None protects against an attacker who holds the key or can change config or the key directory. None protects encryption-off installs.

### Option A: refuse the plaintext marker when an encryptor is wired

- **Change:** add `if c.secretValueEncryptor != nil { error }` in the `metadataPlaintext` branch (`secret_value_crypto.go:70`). The patch is 3 lines (`sketch-patch-option-A-readpath.diff.txt`).
- **Cost:** tiny.
- **Risk / upgrade impact:** every legacy plaintext version (installs that ran v0.87.4 or earlier with encryption on, and installs that turned encryption on later) becomes unreadable. Rollback to it is refused too. On its own, A breaks real data. It must not ship without a conversion step.
- **Does not protect:**
  - encryption-off installs;
  - rows whose envelope stays non-empty (AAD covers those);
  - rollback by relabelling or deleting the newest row (class b);
  - other columns and tables (notification channels: §3D).

### Option B: plaintext rows allowed only under an install-level flag kept in an authenticated place, refused otherwise

Candidate places for the flag:
- (i) **the config file:** outside the store writer's reach, the same pattern as the existing `insecure_allow_*` keys (`dynamic_secrets.insecure_allow_plaintext_dynamic_secret_transport`, `storage.database.insecure_allow_plaintext_database_fallback`);
- (ii) a `system_metadata` row with an HMAC under a KEK-derived key, the way `AuditCheckpointKey` is derived (`server/wire_encryption.go:30`). It must **deny by default**: a store writer can delete the row, so absence has to mean "not allowed";
- (iii) metadata next to the wrapped DEK in the key directory. This is awkward with several replicas, each holding its own copy of the key directory (`internal/encryption/dek_epoch.go:3-10`).

Assessment:
- **Cost:** small for (i), medium for (ii), high for (iii).
- **What it does:** on clean installs (first installed at v0.88.0 or later with encryption on) B is the same as A. On a legacy install where the flag is set, **class a stays fully open for as long as the flag is set**. B only lets an operator choose to keep the hole.
- **Upgrade impact:** none if the flag is set, or the same as A if it is not.
- **Does not protect:** everything A does not, plus flagged installs.
- (ii) and (iii) add a new authenticated-settings mechanism for one boolean; not worth it.

### Option C: authenticate the marker itself

- **Change:** a MAC over (version id, `secret_node_id`, `version_number`, marker) under a key derived from the master key, stored in the metadata, for example `{"plaintext":1,"tag":…}`.
- **Cost:** medium. It is a new metadata shape (an on-disk format change), and the sweep, backup export, the restore checks and `versionMetadataStatus` all have to learn it.
- **Why it is dominated:**
  - Anyone who can compute the tag holds the DEK and could simply **encrypt** the row. C keeps the value in plaintext at rest for no benefit.
  - Existing `{}` rows carry no tag, so they still need a one-time pass that tags them. That pass has exactly the laundering problem D has.
  - It does nothing for encryption-off installs (no key).
- **Does not protect:** the same as A, plus it leaves values readable on disk. **Not recommended.**

### Option D (recommended): A plus an operator-run conversion plus an optional config-file escape hatch

Parts:
1. **Read path:** A.
2. **Conversion: a new offline `admin encryption` subcommand.** Working name: `encrypt-plaintext-versions`; final name: NEEDS DECISION. It:
   - runs under the exclusive key lock, refused while a server is attached, like `rotate`;
   - re-encrypts every plaintext-marker row with its AAD;
   - prints the count and the row ids;
   - writes one audit event;
   - has a `--dry-run` that lists them.
3. **The DEK sweep** refuses a plaintext-marker row with a message that names the subcommand, instead of today's deserialize error. It must not convert silently: rotation is a routine operation and must not launder rows.
4. **Startup** logs a `SECURITY:` line with the count of plaintext-marker rows when an encryptor is wired, and `admin validate --posture` counts it. The server still starts: refusing to start would hand a store writer a one-row denial of service, and per-row reads already fail closed.
5. **Optional bridge:** a config key such as `storage.encryption.insecure_allow_legacy_plaintext_secret_versions` (B-i), logged at every start.

**Why the conversion is operator-run, not a backfill on every boot.** `MigrateNotificationChannelURLsToEncrypted` runs on every start (`internal/storage/store/local_notification_channel_url_migration.go:28-48`, called at `server/wire_notifications.go:39`).

**Sibling finding, notification channels (CANDIDATE / HARDENING, storage layer, 3 of 3 runs, probe `ktamper_notif_launder_probe_test.go.txt`).**
- A store writer replaces `url_enc` with a plaintext-tagged URL of their choosing and sets `url_meta` to NULL.
- The read path refuses the row until the next restart.
- At the next start the backfill re-encrypts it, and the chosen URL becomes a legitimate row encrypted under the server key.
- Reachability: the backfill runs from `server/wire_notifications.go:39` on every start with the encryptor.
- Not proven: the whole server boot end to end, or what such a URL would receive.

Copying that pattern for secret values would only delay class a until the next restart. A conversion that only an operator can start (it needs the master passphrase and an offline run) cannot be triggered by a store writer, and its output lists every row it converted.

Assessment:
- **Cost:** medium: read guard, subcommand, sweep message, startup count, upgrade note, docs fragment, audit event.
- **Risk:** low once converted.
  - Legacy installs that upgrade without converting get per-secret read errors on old versions until they run the subcommand. Most old versions are not current, but a secret never rotated since v0.87 is current and would fail. The upgrade note must say this.
- **Mixed installs (old plaintext rows next to new encrypted ones):** D is the only option that ends in a clean state.
  - A alone breaks them.
  - B keeps the hole open on exactly those installs.
  - C needs the same one-time pass, then keeps the plaintext.
  - With D the mixed install is converted once, after which A holds everywhere. B-i covers the time before the operator converts.
- **Does not protect:**
  - encryption-off installs;
  - a planted row present **when** the operator runs the conversion (it is converted, but listed by id in the output and the audit event; the operator should compare the count with the dry-run taken before upgrading);
  - class b and older checkpoint rows;
  - notification channels (separate fix: §3D sibling, NEEDS DECISION 4).

## 4. Recommendation details

- **Recommend D.** It is the same reasoning the tree already uses for notification channels: "the read path is entitled to assume encryption-active implies no plaintext rows" (`local_notification_channel_url_migration.go:164-189`). D adds the one thing that design lacks: the conversion cannot be started by a store writer.
- **ADR:** not strictly needed.
  - The notification-channel version of the same rule shipped without an ADR (#2433/#2468 are cited in that code; I could not check those numbers with `gh`).
  - There is no ADR index file in `docs/`. ADRs are `docs/adr-NNN-*.md`; the highest number is 134 (128 is absent). Unnumbered proposals use `docs/adr-draft-<slug>.md`, for example `adr-draft-dek-rotation-reverse.md`.
  - If the owner wants the B-i escape hatch or wants the rule "encryption on ⇒ no plaintext secret versions" stated as an ADR-claimed property, write `docs/adr-draft-no-plaintext-secret-versions-when-encrypted.md`. No number reserved.
- **What changes:**

| area | change |
|---|---|
| API | no new endpoint. `GET` of a secret value returns an error (the same class as today's "malformed encryption metadata" refusal) for a plaintext-marker row on an encrypted install |
| CLI | new `admin encryption` subcommand; `rotate` gets a new refusal message |
| On-disk format | none (that is D's advantage over C) |
| Upgrade note | yes: `docs/upgrading.d/<slug>.md`, "installs that ran v0.87.4 or earlier with encryption on, or turned encryption on later: run the subcommand before or right after upgrading; `rotate --dry-run` failing today is the symptom" |
| Config docs | a fragment only if the B-i escape hatch is taken (`docs/configuration.d/storage__encryption__insecure_allow_legacy_plaintext_secret_versions.md`) |
| Audit event | yes, one per conversion run (count and ids, never values) |
| Invariant | new `internal/core/INVARIANTS.d/INV-CORE-no-plaintext-secret-version-when-encrypted.md`, guarded by the red test in §5 |
| Closure | a closure row (`docs/security-closures.d/`) when it lands |

## 5. Red-first test sketch (recommended option) and the red run

- **File:** `/mnt/data/wave8/out/KTAMPERDESIGN1/ktamper_class_a_redfirst_test.go.txt`. To run it, install it as `internal/core/ktamper_class_a_redfirst_test.go`.
- **`TestKTamperClassA_EmptiedMetadataRefusedWhenEncryptorWired`**, four subtests (`sql-null`, `empty`, `empty-object`, `json-null`):
  - uses a file-backed SQLite DB and the real `encryption.Service`;
  - creates the secret through core, checks the honest read (control), then rewrites the newest row in place;
  - reads through a fresh core, so there is no latest-version cache;
  - asserts an error and that the chosen bytes are not returned.
- **`TestKTamperClassA_PlaintextRowReadsWhenEncryptionDisabled`** is the control: an encryption-off core still writes and reads `{}` rows. It is green before and after the change, and it checks its own premise (the stored metadata is `{}`).

**Red on this tree** (`6f01f3d77f`; the file was placed temporarily, then removed; 3 of 3 runs identical; `.scratch/red-run{1,2,3}.log`):

```
=== RUN   TestKTamperClassA_EmptiedMetadataRefusedWhenEncryptorWired/sql-null
        	Error:      	An error is expected but got nil.
        	Messages:   	an emptied-metadata row must be refused while an encryptor is wired; served 25 bytes
(... identical for empty, empty-object, json-null ...)
--- FAIL: TestKTamperClassA_EmptiedMetadataRefusedWhenEncryptorWired (1.35s)
--- PASS: TestKTamperClassA_PlaintextRowReadsWhenEncryptionDisabled (0.01s)
FAIL	github.com/keyorixhq/keyorix/internal/core	1.621s
```

**Green with the sketch patch**, in a throwaway detached worktree, since removed:
- both new tests pass;
- `internal/core` in three chunks (`^Test[A-Ra-r]` ok 539 s; `^Test[Ss]`; the rest ok 71 s): the only failure is `TestSecretValue_PlaintextRowStillReadable`, the deliberate-design pin, to be **replaced** by the owner's decision, not adjusted;
- `FuzzBackupRestoreRoundTrip|TestBackupRoundtrip*` (`server/admin`), `FuzzUpgradeFromOldSchema|FuzzUpgradeInterrupted` seeds (`internal/storage`) and `TestSecretValueEncryptedAtRest` (`server`): all ok.

**What this oracle does NOT verify:**
- the conversion subcommand (it needs its own red/green test: a `{}` row is encrypted, and the read afterwards returns the original value);
- the sweep refusal message;
- PostgreSQL;
- whether the HTTP or gRPC status mapping of the new error is right;
- `server/faultops` (the whole package hit the 9-minute cap under the patch; not split up);
- the full `server/http` suite;
- `internal/tamperbind`, which **is not in this tree** (no ref has it), so PR 5912's own pins could not be run here.

One unrelated failure: `TestAnchorRead_NoneAuthenticates_NotProven` (`internal/auditverify`) fails on the **unpatched** tree too (`.scratch/base-anchor.log`), so it is not caused by the change. See LEFTOVERS.

## 6. Out of scope (the expected differences from the private note)

- **Class b, rollback by relabelling, moving or deleting the newest version row.** Threat-model paragraph: *"A store writer can make an earlier, intact version current by deleting or renumbering newer version rows. Version history is not authenticated as a whole, by design: per-row AAD binds a value to its own (secret, project, version number), not to being the latest. Detection of history rollback belongs to the audit chain and its signed checkpoints, not to the value read path."*
- **Older checkpoint rows not verified.** Threat-model paragraph: *"The offline verifier authenticates only the latest audit checkpoint (`CheckpointStatus`). Damage to an older checkpoint row is not reported, because each checkpoint commits to the whole chain before it, and the chain is re-verified from the latest one."*

## NEEDS DECISION (owner)

1. **Approve option D** (recommended), or A only, B-i only, or C.
2. **The B-i escape hatch:** offer `storage.encryption.insecure_allow_legacy_plaintext_secret_versions` for one or two releases (recommended, logged at every start), or no escape hatch.
3. **Name and placement of the conversion subcommand** (recommended: `keyorix-server admin encryption encrypt-plaintext-versions`, offline, `--dry-run`), and whether `rotate` refuses with a pointer to it (recommended) or converts during the sweep (not recommended: launders).
4. **Notification channels (sibling CANDIDATE):** whether to change `MigrateNotificationChannelURLsToEncrypted` from every boot to a one-time run, gated by the operator or by a deny-by-default authenticated marker. This is a separate private fix: TODO-ISSUE.
5. **The DEK-sweep DEFECT** on legacy plaintext secret rows: fix it together with D (recommended) or separately, and whether `known-limitations.md` gets an interim note (it is public, and the note would hint at class a: the owner must judge disclosure timing).
6. **Disclosure:** keep class a private until D lands, per the private note's rule.

## LEFTOVERS

- TODO-ISSUE: class a fix (option D).
- TODO-ISSUE: DEK sweep aborts on legacy plaintext secret versions.
- TODO-ISSUE: notification-channel backfill launders store-planted plaintext URLs.
- TODO-ISSUE: `scripts/release-qa/scalegen/main.go:109` writes NULL-metadata rows. Under D their reads fail, and DEK rotation on such a DB already fails today. Write envelopes or `{"scalegen":true}` instead.
- TODO-ISSUE: `TestAnchorRead_NoneAuthenticates_NotProven` fails on the unpatched `6f01f3d77f` in this environment (not investigated).
- Not traced by hand: ADR-122 site-replica feed (whether it carries or rewrites `secret_versions` metadata); the full `restore` preflight; `server/faultops` and the `server/http` suites under the patch.
- Issue and PR numbers quoted from code comments or commit subjects (#878, #2162, #2433, #2468, #94, PR 5912) were not checked with `gh` (forbidden in this run).

## Appendix: artefacts (paths and sha256)

| sha256 | path |
|---|---|
| `6681b8bd16fee75f9608d37249ab3b664337afb98c17289aad739165eb6be94a` | `/mnt/data/wave8/out/KTAMPERDESIGN1/ktamper_class_a_redfirst_test.go.txt` |
| `a93a3820e3e04673df2bb0b0d96a0aa86ce9b824c30728b000fcd414707f5958` | `/mnt/data/wave8/out/KTAMPERDESIGN1/sketch-patch-option-A-readpath.diff.txt` |
| `f1eb0a58be66023ab9b4f45e464a673d292e3e5d27c335ad0aa3deddeb45e1ea` | `/mnt/data/wave8/out/KTAMPERDESIGN1/ktamper_sweep_plaintext_probe_test.go.txt` |
| `3e3b1f77d08cb963a4a6c3a8bddcae210ec86f1fda67a5bcf08038298e110e5d` | `/mnt/data/wave8/out/KTAMPERDESIGN1/ktamper_notif_launder_probe_test.go.txt` |
| `b58d2a389e2bcf03aee1bb76929c8a229534562b82cd5ee06c6e358b90c0c375` | `../ktamper1-README.md` (input, private) |
| `d49649bf92a74057e430ee76dba106534d4eda79a0ad38bcde02d618e7e102ca` | `../ktamper1-gaps_test.go.txt` (input, private) |

The logs are in the clone under `.scratch/` and are not committed.

KTAMPERDESIGN1 DONE
