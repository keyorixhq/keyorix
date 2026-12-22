# Non-interference between principals and projects (KNONINT-1)

A metamorphic oracle that needs no model of the expected answer. The authorization
harnesses (`FuzzCoreOperationSequence`, the revoke and auth-FSM harnesses,
`FuzzMultiTenantIsolation`) compare the server with a shadow model or assert
deny-direction properties on a fixed two-tenant world. None of them asks the
converse: does one tenant's *activity* change what another tenant sees?

## The claim

Let P be a project and B a principal with no membership in P: no grant at project
scope, no global grant that reaches P, no share of any object in P.

> B observes the same thing after principal A has acted in P as B observes
> without A's actions having happened.

"Acted" means any sequence of create, rename, delete, restore, share, revoke and
read operations on P and its objects. The comparison is between two stores that
start from the same image: run 1 applies A's sequence, run 2 applies nothing;
then the same probe script is run as B on both and the observations are compared.

## What B observes

For every probe the observation is the tuple

| part | compared as |
|---|---|
| status code | exact |
| response body | after the masking rule below |
| list size (array length, `total`/`count`-style fields) | exact |
| pagination (page, page size, totals, next markers) | exact |
| error strings | exact (as part of the body) |
| order of list items | exact |
| audit entries visible to B | the body of B's project-scoped secret audit read |

Probes (fixed script, fed only with B's token): project list, project get by guessed
ids, secret list (plain, paginated, with a search term), secret get by guessed ids,
by-name and by-ref lookups of guessed names, create with names that collide with
what A may have made (project and secret), B's own create in its own project,
environments list, notifications list, dashboard stats, the audit view of a secret
in B's project (`/secrets/{id}/audit`) and the inventory export of B's project
(`/projects/{id}/secrets/inventory.csv`).

User search, the deployment-wide audit list/search and the global inventory export
(`/secrets/inventory.csv`) need a global grant (`users.read`, `audit.read`). A holder of
one is not a non-member, so B always gets the same constant 403 there: those probes
are compared as a **uniform denial only** and say nothing about audit or export
content. `TestNonInterference_ProbesReachable` fails unless the probes that carry the
claim answer 2xx to B, so a probe cannot silently become a constant denial.

## Masking rule (what may legitimately differ)

Shared state exists, and a difference that is only the shared state is not a leak:

1. **Id sequences.** Auto-increment ids that A's actions consume. Values of keys
   `id`, `ID`, `*_id`, camelCase `*Id` (lower-case prefix), `request_id`, `trace_id` are replaced with `<id>`.
   Ids B asks about (the guessed ids) are part of the probe, not of the response.
2. **Timestamps.** Values under keys ending `_at`, `_time`, `timestamp`, `expires`,
   `expiry` (case-insensitive) are replaced with `<ts>`; a date-looking value under any
   other key is compared.
3. **Global counters** that count the whole deployment by design are listed in the
   `niMaskedKeys` table of the harness with the design reason; none is listed today.

Everything else is compared. The masking is applied identically to both runs; it never
looks at which run a value came from.

## Classes

| class | meaning |
|---|---|
| LEAK-EXISTENCE | status differs (403 vs 404, 200 vs 403, …) for the same probe |
| LEAK-COUNT | both answers are 2xx lists and the number of items or a total differs |
| LEAK-ORDER | same items, different order |
| LEAK-ERROR-TEXT | same non-2xx status, different error text |
| LEAK-CONTENT | any other difference of a 2xx body |

The first matching class in that order is reported; a run fails only on a difference
that survives the masking rule.

## What this oracle does NOT verify

- Timing, response size on the wire, rate-limit counters, connection behaviour.
- Anything leaving the process: e-mail, webhooks, notification delivery, log files,
  metrics. Only the in-process notification *list* B can read is probed.
- B observing A through a *shared* object by design (membership, share, global role).
- Whether the shared answer is *right*; equal wrongness passes.
- Principals other than the single B profile (one project-scoped member of another
  project, one with no grants); the global admin view is not a non-member view.
- gRPC and the CLI; only the REST router is driven.
- Interleavings: A's sequence completes before B's script runs.
- PostgreSQL: the harness runs on SQLite images.

Harness: `server/http/noninterference_test.go`; fuzz target `FuzzNonInterference`;
red proofs in `TestNonInterference_RedProof*`.
