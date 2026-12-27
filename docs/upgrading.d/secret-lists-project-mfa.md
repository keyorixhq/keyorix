## Secret lists refuse a session without a second factor when a returned row belongs to a project that requires MFA

**What changes.** For a project with `require_mfa` set, `GET /api/v1/secrets/{id}` already
answered 403 `ProjectMFARequired` to an interactive session that had not confirmed a second
factor. The lists that can return rows of several projects now answer the same way when any
row they would return belongs to such a project: `GET /api/v1/secrets`,
`/api/v1/groups/{id}/shared-secrets`, `/api/v1/groups/{id}/shares`,
`/api/v1/secrets/quota-report`, `/api/v1/secrets/inventory.csv`,
`/api/v1/secrets/name-conformance`, `/api/v1/secrets/usage/most-accessed`,
`/api/v1/secrets/usage/unused`, `/api/v1/folders`, `/api/v1/rotation-policies`,
`/api/v1/rotation-policies/evaluate`, `/api/v1/rotation-policies/status` and
`/api/v1/rotation-calendar`. The whole response is refused; rows are not filtered out. This
matches the gRPC `ListSecrets`.

**Who sees it.** Only interactive sessions without a confirmed second factor (for example an
SSO login, or an account that enrolled after signing in), and only while a project in the
result requires MFA. PATs and machine tokens are not affected, and nothing changes for a
deployment where no project sets `require_mfa`.

**What to do.** Confirm the second factor for the session (`POST /api/v1/auth/mfa/stepup` with
an authenticator code, `keyorix mfa stepup` in the CLI, or passkey re-authentication; a
recovery code does not confirm the session), or enrol one first. A script that lists as such a
session can pass `project_id=` for a project that does not require MFA, or use a PAT.
