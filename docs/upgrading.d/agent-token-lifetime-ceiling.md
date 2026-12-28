## Agent identity tokens expire within 90 days

**What changes.** A bearer token for a machine identity of type `agent` must now expire at most
90 days after issuance. `POST /api/v1/projects/{id}/machine-identities/{mid}/tokens` (gRPC
`IssueMachineToken`, `keyorix machine token issue`, the web form) for an agent identity is refused
with 400 (gRPC `InvalidArgument`) when it asks for `never_expires` or for `expires_in_days` above
90. Rotation (`replace_credential_id`) follows the same rule, and a refused rotation leaves the old
token in place. The default lifetime (90 days) is accepted. The ceiling is fixed; there is no
setting for it. Identity types other than `agent` are unchanged.

**Tokens already issued do not change.** An agent token issued before the upgrade with no expiry,
or with one later than 90 days, keeps authenticating until its stored expiry, or until it is
rotated or revoked.

**What to do.** List each agent identity's tokens with
`GET /api/v1/projects/{id}/machine-identities/{mid}/tokens`. Rotate every token whose
`expires_at` is empty or more than 90 days away (`replace_credential_id`, or
`keyorix machine token issue` followed by a revoke). Automation that issues agent tokens with
`--never-expires` must pass `--expires-in-days` between 1 and 90 instead.
