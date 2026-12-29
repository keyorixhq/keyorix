## Agent identity tokens expire within 90 days

**What changes.** A bearer token for a machine identity of type `agent` must now expire at most
90 days after issuance. `POST /api/v1/projects/{id}/machine-identities/{mid}/tokens` (gRPC
`IssueMachineToken`, `keyorix machine token issue`, the web form) for an agent identity is refused
with 400 (gRPC `InvalidArgument`) when it asks for `never_expires` or for `expires_in_days` above
90. Rotation (`replace_credential_id`) follows the same rule, and a refused rotation leaves the old
token in place. The default lifetime (90 days) is accepted. The ceiling is fixed; there is no
setting for it. Identity types other than `agent` are unchanged.

**Tokens already issued are capped at the first start.** At every server start, an agent token
stored with no expiry, or with one later than 90 days after it was created, has its expiry
lowered to 90 days after its creation. A token created more than 90 days ago therefore stops
authenticating as soon as the upgraded server starts. Each lowered token gets one
`machine_identity.token_lifetime_capped` audit event (actor `system`) naming the token, its old
expiry and its new one, and the server log says how many were lowered. Revoked tokens, tokens
already within the limit, and tokens of non-agent identities and users are not changed. If the
step fails (for example the database is read-only), nothing is changed, the server logs an
`ERROR: agent token lifetime cap` line and starts anyway, and the next start retries. Several
replicas starting together lower each token once and write one event per token between them.
During a rolling upgrade a replica still on the old version can issue a long-lived agent token
after an upgraded one has started; the next start of an upgraded replica caps it.

**What to do.** Before upgrading, list each agent identity's tokens with
`GET /api/v1/projects/{id}/machine-identities/{mid}/tokens` and find the ones whose `expires_at`
is empty or more than 90 days after `created_at`. Issue each agent a replacement token with
`--expires-in-days` between 1 and 90 (`replace_credential_id` rotates in one call) and roll it
out before the upgrade, so no agent loses access when its old token is capped. After the
upgrade, search the audit log for `machine_identity.token_lifetime_capped` to see which tokens
were lowered. Automation that issues agent tokens with `--never-expires` must pass
`--expires-in-days` between 1 and 90 instead.
