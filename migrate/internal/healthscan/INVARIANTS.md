# healthscan invariants

`healthscan` is the read-only `keyorix-migrate scan` health check pointed at a customer's
Vault during a pilot: every listing, mount table and role list it follows is attacker-shaped
input. The rules a change here must keep are below; each links to the test that enforces it.

New invariants go in `INVARIANTS.d/INV-HEALTHSCAN-<kebab-slug>.md` (one per file), not
appended here.

Format: `INV-HEALTHSCAN-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.
