# internal/webauthnrp invariants

Read this before changing anything in `internal/webauthnrp` (the relying party that runs the
WebAuthn ceremonies for `internal/core`: registration, second-factor login, step-up
re-authentication and passwordless login). Each rule names the test that fails when it stops
being true.

Format: `INV-WEBAUTHNRP-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

Invariants are kept one per file in `INVARIANTS.d/` (see `docs/invariants-fragments.md`).

## Ceremony verification
