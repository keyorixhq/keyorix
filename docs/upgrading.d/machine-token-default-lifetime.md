## A machine token issued without a lifetime expires after 90 days

**What changes.** `POST /api/v1/projects/{id}/machine-identities/{mid}/tokens` (and the gRPC
`IssueMachineToken`, `keyorix machine token issue`, and the web form) with no lifetime, or
`expires_in_days: 0`, now issues a token that expires **90 days** after issuance. Before, it
issued a token that never expired (ADR-030, Amendment 2026-12-24).

- **A token that never expires** must be asked for: JSON `"never_expires": true`, gRPC
  `never_expires = true`, CLI `--never-expires`, or "Never expires" in the web form's lifetime
  select.
- **`never_expires` with `expires_in_days` > 0** is refused with 400 (gRPC `InvalidArgument`); the
  CLI refuses `--never-expires --expires-in-days N` before sending anything.
- **Tokens already issued do not change.** A never-expiring token issued before the upgrade stays
  never-expiring until it is rotated or revoked.

**What to do.** Automation that issues machine tokens and relies on them never expiring must send
`never_expires: true` (or `--never-expires`), or better, rotate before the expiry the answer
returns in `expires_at`. To find existing never-expiring tokens, list a machine's tokens: the
ones without `expires_at` never expire.
