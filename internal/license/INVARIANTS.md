# internal/license invariants

Read this before changing anything in `internal/license`. It re-exports the offline licence
gate (`pkg/licenseverify`) for the server and keeps the licence clock high-water mark: the
latest time the deployment has recorded, in `system_metadata`, that the gate evaluates
against.

Format: `INV-LICENSE-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-LICENSE-<slug>.md`, one per file.
