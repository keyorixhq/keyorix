# internal/dynamic invariants

Read this before changing a dynamic-secret backend engine (`Issue` / `Revoke` /
`Renew`). `core` stamps a lease `revoked` whenever `Revoke` returns nil and records
`revoke_failed` (lease unrevoked, retried by the expiry sweep) when it returns an error,
so what an engine counts as success decides what the audit trail claims.

Format: `INV-DYN-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-DYN-<slug>.md`, one per file. This package had no
`INVARIANTS.md` before issue #5597; only that rule is written down so far, it is not a
survey of the package.
