# pkg/bundleverify invariants

Read this before changing anything in `pkg/bundleverify`. It verifies a signed, offline update
bundle (ADR-064) and stages its components. It is fail-closed: a bundle that does not verify
stages nothing.

Format: `INV-BUNDLEVERIFY-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-BUNDLEVERIFY-<slug>.md`, one per file.

## Signed format

Format and signature rules: `INVARIANTS.d/`.
