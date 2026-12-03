# internal/privateca invariants

Read this before changing anything in `internal/privateca`. This package wires the pure
`internal/localca` into the server for ADR-126 `private-ca` (section 2.3): the encrypted
`tls_ca` row, its creation exactly once, the root-key export, the in-memory renewing
certificate source and its audit events. Its core property is fail closed: no certificate is
served that the CA, the configured names and the audit trail do not all vouch for.

Format: `INV-PRIVATECA-<slug> <rule>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-PRIVATECA-<slug>.md`, one per file.
