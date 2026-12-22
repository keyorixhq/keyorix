# pkg/licenseverify invariants

Read this before changing anything in `pkg/licenseverify`. It verifies an offline, signed
licence token (ADR-065) and decides what it grants. It is fail-safe: every failure degrades
to the community baseline and never denies access to secrets. It has no storage: a caller
that keeps server state (the clock high-water mark) passes it in.

Format: `INV-LICENSEVERIFY-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-LICENSEVERIFY-<slug>.md`, one per file.
