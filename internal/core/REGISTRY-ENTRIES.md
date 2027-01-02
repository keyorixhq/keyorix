# Registry tables: one file per entry; never append to a shared list.

Guard tables in this package that every security PR used to append to are
populated by one Go test file per row, each registering itself from `init()`.
Two PRs that each add a row touch two different files, so they never conflict.
Full explanation: `registry_entries_test.go`.

| Table | New row = a new file | Register function |
|---|---|---|
| `mfaStepUpPurposeAllowlist` | `guards/mfa_stepup_purpose_allow_entry_<slug>_test.go` (in `internal/core/guards`, next to the guard that reads it) | `registerMFAStepUpPurposeAllow` |
| `g4FuzzSeedPrograms` (FuzzCrossReplicaInvariants seeds) | `cross_replica_seed_entry_<issue>_test.go` | `registerG4FuzzSeed` |
| `bestEffortCallAllowlist` (INV-CORE-34 call-site guard) | `guards/besteffort_callsite_allow_entry_<slug>_test.go` (in `internal/core/guards`, next to the guard that reads it) | `registerBestEffortCallAllow` |
| `actorLivenessClasses` (INV-CORE-grant-rechecks-actor-in-tx; classes of `requireActorActive`/`requireInviterActive` callers that do not re-check in their transaction) | `guards/actor_liveness_class_entry_<source file>_test.go` (one file per `internal/core` source file, in `internal/core/guards`) | `registerActorLivenessClass` |
| `legalHoldExemptDeleters` (INV-CORE-legal-hold-place-ordered-against-audit-purge bulk-delete guard) | `guards/legal_hold_exempt_deleter_entry_<slug>_test.go` (in `internal/core/guards`, next to the guard that reads it) | `registerLegalHoldExemptDeleter` |
| `restartUnfinishedExempt` (INV-CORE-audit-restart-unfinished-refusals guard; keys `internal/core.<Func>`, `outside:<dir>.<Func>`, `kek:<dir>.<Func>`) | `guards/restart_unfinished_exempt_entry_<slug>_test.go` (in `internal/core/guards`, next to the guard that reads it) | `registerRestartUnfinishedExempt` |
| `secretNodesRawSQLAllowlist` (INV-CORE-30 sweep) | `secret_nodes_allow_entry_<slug>_test.go` | `registerSecretNodesRawSQLAllow` |
| `pendingSeedFix` | `pending_seed_fix_entry_<issue>_test.go` | `registerPendingSeedFix` |
| `moreRevKinds` (owed kinds of TestRevocationAudit_EffectCommitsAndRowIsOwedNeverLost) | `revocation_owed_audit_entry_<slug>_test.go` | `registerRevKind` |
| `failOpenKnownOpen` (fail-open oracle findings on main, filed and not yet fixed; docs/fuzzing/failopen-oracle.md) | `failopen_known_open_entry_<slug>_test.go` | `registerFailOpenKnownOpen` |
| `emptyValueKnownOpen` (empty-value oracle findings on main, not yet fixed; docs/fuzzing/failopen-oracle.md) | `failopen_known_open_entry_<slug>_test.go` | `registerEmptyValueKnownOpen` |
| `nameTextEntryPoints` (core functions that store a free-charset name; TestEveryNameEntryPointChecksNameText) | `name_text_entry_point_<function>_test.go` | `registerNameTextEntryPoint` |
| `preProofIdentityEntryPoints` (core functions that resolve an account from a caller-supplied identifier, classified pre-proof or after-proof; TestEveryIdentityEntryPointIsClassifiedPreProofOrAfter) | `preproof_identity_entry_<source file>_test.go` (one file per core source file, holding that file's rows) | `registerPreProofIdentityEntryPoint` |
| `grantRaceScenarios` (forced cross-replica grant races under every interleaving; TestGrantRace_CrossReplicaPostgres) | `grant_race_entry_<slug>_test.go` | `registerGrantRace` (a dual-control case as data: `registerDualControlRace`) |

Put the row's reasoning comment above the `register…` call, in that file. Do not
add a row to the table's declaration (those literals are empty on purpose). A
duplicate name or key panics at package init.

New cross-replica check-then-act review tests (`TestCTAReview_*`) go in their OWN
`cta_review_<name>_postgres_test.go` file, reusing the `newCTAReview` fixture, not
at the end of `concurrency_check_then_act_exempt_review_postgres_test.go`.
