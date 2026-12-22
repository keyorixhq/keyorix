# Algebra of operations: laws that need no model

A sequence fuzzer normally needs a shadow model to say what the right answer
is. A **law** does not: it names two operation sequences that must be
indistinguishable, runs both from a reset state against the real system, and
compares what an **observation function** can see. The system is its own
reference. The shadow-model fuzzers (`FuzzKeyorixHTTPAPISequence`,
`FuzzCoreOperationSequence`) stay as they are; laws catch the class of defect
where the model and the implementation share a wrong assumption, because no
assumption about the right answer is made at all.

Four shapes of law are used:

| Shape | Form | Example |
|---|---|---|
| inverse pair | `X;X⁻¹ ≡ ε` | grant then revoke leaves no decision behind |
| idempotence | `X;X ≡ X` | the same request applied twice equals once |
| commutation | `X;Y ≡ Y;X` for independent `X`, `Y` | operations on different secrets |
| congruence | `s ≈ s′ ⇒ s·t ≈ s′·t` | observationally equal states stay equal under every later operation |

`≡` always means "equal under the observation function of that law", never
"byte-identical database". What each observation masks is part of the law and is
listed below.

## Runner

`internal/fuzzutil/laws` is the domain-independent runner. `laws.Check(sys, obs,
law, base, tail, params)` runs `base ++ lhs ++ tail` and `base ++ rhs ++ tail`
from a reset state and compares `obs()`. `base` is the fuzzer-chosen prefix that
puts the system in an arbitrary state; `tail` is a fuzzer-chosen suffix that
probes "every later decision". On a mismatch the runner re-runs the pair once
(a mismatch that does not reproduce is reported as an unstable observation, never
dropped) and then shrinks `base` and `tail` one step at a time to the shortest
sequence that still fails. A congruence law first requires the two sides to be
equal without the tail; a pair that is already distinguishable is reported as
not applied, because another law owns it.

The in-process target is `FuzzKeyorixOperationLaws`
(`server/http/operation_laws_fuzz_test.go`). It reuses the world of
`FuzzKeyorixHTTPAPISequence` (`apiFuzzWorld`: real router, auth middleware,
handlers, core, crypto, SQLite) and its operation surfaces: grant/revoke through
the core, create/update/rotate/delete/read over HTTP. `internal/fuzzutil/linearize`
models concurrent histories and is not used here; concurrent pairs belong to the
race oracles.

Input encoding: byte 0 picks the law, bytes 1-4 its parameters, byte 5 the tail
length (0 to 3), then four bytes per operation (kind, A, B, C), at most 20
operations. The seed corpus holds one seed per law. Setting
`KEYORIX_LAWS_ONLY=<law name>` forces every input onto one law, so a fixed time
budget can be spent per law.

```
go test ./server/http -run 'FuzzKeyorixOperationLaws$'          # seeds, one per law
go test ./server/http -run '^$' -fuzz 'FuzzKeyorixOperationLaws$' -fuzztime 60s
KEYORIX_LAWS_ONLY=grant-revoke-cancel go test ./server/http -run '^$' -fuzz 'FuzzKeyorixOperationLaws$' -fuzztime 60s
```

## Observation functions

| Name | What "state" means | Masked (not observed) |
|---|---|---|
| `decisions` | for the admin and each of the three fuzz principals, for each probe secret (`sa`, `sb` and logical slots `s0..s3` in project A): the read decision (status code) and, on a 200, the value | database ids, version counters, timestamps, per-run secret names (probes are labelled by logical slot), audit rows |
| `tenantB` | `decisions` restricted to the project-B secret | as above |
| `history` | the value of version 1 of every secret ever created in the run | current values (a rotation is meant to change them) |
| `audit` | `decisions` plus, per logical secret object, the sequence of mutation audit classes (`created`, `updated`, `rotated`, `deleted`) in event order | ordering across different objects, read events, ids, timestamps |

Handlers write audit events asynchronously, so the adapter waits after each
successful mutation until the object's event count has caught up. Without that
barrier two sequential requests could land their events in either order and the
per-object order would not be deterministic.

## Declared exceptions

These differences are real and are excluded from the observation on purpose.
They are not violations:

- **Version counter.** Create-then-delete and rotate-and-back advance
  `version_number`; no law compares it.
- **Audit trail.** Create-then-delete leaves `secret.created` and
  `secret.deleted` events that a never-created secret does not have. Only the
  `audit` observation reads audit rows, and only in laws where both sides run
  the same operations.
- **Identifiers.** Row ids and per-run names differ between the two sides.
- **Soft-deleted rows** remain in the store; a read of such a secret must look
  like a read of a missing one.

## Laws

Status `implemented` means run by `FuzzKeyorixOperationLaws` against the
in-process server with SQLite. Status `process-level` means the property needs
real key files or an archive on disk and is anchored to the existing process
harness named in the source column; it is not run by this target. Status
`pending` means no operation on main exposes it yet.

| # | Law | Source | Observation | Exceptions | Status |
|---|---|---|---|---|---|
| L01 | `revoke(p,j) ≡ grant(p,j); revoke(p,j)`: grant then revoke equals no grant, for every later decision (the tail) | `FuzzKeyorixHTTPAPISequence` read-after-revoke state; `server/http/revoke_oracle_test.go` | `decisions` | none | implemented: `grant-revoke-cancel` |
| L02 | `grant(p,j) ≡ grant(p,j); grant(p,j)`: a repeated grant equals one | idempotent request rule; `core.AssignUserRole` | `decisions` | none | implemented: `grant-idempotent` |
| L03 | `revoke(p,j) ≡ revoke(p,j); revoke(p,j)`: a repeated revoke equals one (including revoking an absent grant) | same | `decisions` | none | implemented: `revoke-idempotent` |
| L04 | `grant(p,j); revoke(q,k) ≡ revoke(q,k); grant(p,j)` for `(p,j) ≠ (q,k)`: independent permission changes commute | linearizable register families in `server/http/concurrent_linearizable_fuzz_test.go`, here sequential | `decisions` | none | implemented: `grant-revoke-commute-disjoint` |
| L05 | `delete(s) ≡ create(s,v); delete(s)`: create then delete equals never created | `mutationProbe` in `server/http/api_sequence_fuzz_test.go` | `decisions` | version counter, audit trail, soft-deleted row | implemented: `create-delete-cancel` |
| L06 | `delete(s) ≡ delete(s); delete(s)`: a repeated delete equals one | idempotent request rule | `decisions` | audit trail | implemented: `delete-idempotent` |
| L07 | `update(s,v) ≡ update(s,v); update(s,v)`: an update with the same value, repeated, equals one | idempotent request rule; `PUT /api/v1/secrets/{id}` | `decisions` | version counter | implemented: `update-same-value-idempotent` |
| L08 | `rotate(s,y) ≡ rotate(s,x); rotate(s,y)`: only the last rotation is visible to a read | `core.RotateSecret` (`internal/core/secrets.go`) | `decisions` | version counter | implemented: `rotate-supersede` |
| L09 | `rotate(s,x) ≡ ε` under `history`: a rotation never changes or loses a prior version (read of version 1 before equals after) | `internal/core/versions.go` | `history` | current value | implemented: `rotate-keeps-prior-version` |
| L10 | `X(s); Y(t) ≡ Y(t); X(s)` for `s ≠ t` and `X`,`Y` from create, delete, update, rotate: operations on different secrets commute, in final logical state and per-object audit order | `mutationProbe` audit-completeness oracle | `audit` | order across objects | implemented: `different-secrets-commute` |
| L11 | a grant or revoke in tenant A never changes a decision on a tenant-B secret | `server/http/multitenant_isolation_fuzz_test.go` | `tenantB` | none | implemented: `tenant-grant-frame` |
| L12 | `read(who,ref) ≡ ε`: a read changes nothing observable | `FuzzKeyorixHTTPAPISequence` read oracle | `decisions` | read audit events, access statistics | implemented: `read-is-pure` |
| L13 | if `s ≈ s·N` (N from: grant+revoke, create+delete, read) then `s·t ≈ s·N·t` for every tail `t`: observationally equal states stay equal | congruence of the observation under the other laws | `decisions` | as L01, L05, L12 | implemented: `neutral-sequence-congruence` |
| L14 | export then import into an empty scope restores the same logical state: the set of readable name-to-value pairs per principal | `cli/cmd/secret_export.go`, `cli/cmd/secret_import.go` | name→value map per principal | ids, versions, audit trail, timestamps | pending: the export surface is CLI-side, the in-process world has none |
| L15 | rotate the KEK twice (or rotate and rotate back): every secret stays readable with an unchanged value | `server/admin/keylifecycle_process_fuzz_test.go`, `internal/encryption/keymanager_rewrap_crash_consistency_fuzz_test.go` | readable value per secret after reopen | key-file bytes, KEK epoch, `key.rotated` audit rows | process-level |
| L16 | read before KEK rotation equals read after, per secret | same | readable value per secret | same | process-level |
| L17 | backup, restore, backup: the second archive has the first archive's content | `server/admin/backup_roundtrip_metamorphic_fuzz_test.go` (`FuzzBackupRestoreRoundTrip`, oracles 1 and 4) | normalised per-table rows of the archive | restore timestamps, restore token, audit rows the restore itself adds | process-level |
| L18 | `create(s,v); delete(s)` differs from `ε` by exactly `{secret.created: +1, secret.deleted: +1}` in audit class counts and nothing else: the declared exceptions of L05 are exact, not a loophole | L05 exceptions above | audit digest class counts | none | pending: needs a class-count observation; the audit barrier above is in place |

L01 to L13 are the thirteen implemented laws; every one has a seed.

## Red proof

`FuzzKeyorixOperationLawsPlanted` (`server/http/operation_laws_planted_fuzz_test.go`)
plants three violations in the adapter (test code only; no production change)
and requires the runner to find each with its shortest failing sequence, while the
same instance on the unplanted system passes:

| Plant | Law that finds it | Shortest sequence |
|---|---|---|
| a repeated identical request is applied as a new request | L07 `update-same-value-idempotent` | `create; update ≡ update; update` |
| a rotation drops the prior version | L09 `rotate-keeps-prior-version` | `create; rotate ≡ ε` |
| a revoke is acknowledged but the grant stays | L01 `grant-revoke-cancel` | `revoke ≡ grant; revoke` |

## Adding a law

1. Pick the observation first. Write down what it masks and why.
2. Add a `lawEntry` to `lawTable` with a `Pair` function; return `ok=false` for
   parameter combinations that do not describe the law (for example two secrets
   that turn out to be the same slot).
3. Add one seed whose base puts the system in a state where the law can bite.
4. A law that only holds under a precondition on `base` is a congruence law or
   needs a form that absorbs the precondition (L01 is stated as
   `revoke ≡ grant; revoke` so it needs none).
