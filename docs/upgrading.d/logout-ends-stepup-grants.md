## Logout ends the step-up grant for restricted secrets

With `classification.restricted_requires_mfa_stepup` on, reading a restricted secret needs an unexpired MFA step-up grant. The grant belongs to the user, not to one session. Until this release it outlived a logout for the rest of its window (15 minutes by default): a personal access token of the user, or another browser session, could still read restricted secrets after the user signed out.

From this release, a logout (`POST /auth/logout`) and revoking one of your own sessions (`DELETE /api/v1/auth/sessions/{id}`, the Sessions page) delete every step-up grant of the user, the restricted-read grant and the re-authentication grant, in the same transaction as the session (ADR-135 D3). This happens also when the user has other live sessions.

**What users and automation will see.** Other sessions of the user stay signed in. The next restricted-secret read from any of them, or from a PAT of the user, is refused with `403` (`Access denied`, the same answer as before the first step-up), until the user confirms the factor again (`POST /api/v1/auth/mfa/stepup`, or a passkey sign-in). A CI job that reads restricted secrets with a PAT under a step-up opened by a person now stops working when that person logs out. Reads of non-restricted secrets are not affected.

**Audit.** The `auth.logout` and `session.revoked` rows now say that the user's step-up grants were ended. If the grant delete fails, the session is not deleted either and the request answers `500` (`503` while storage is unavailable), so the client can retry; a session is never ended with a grant left live.

Nothing to configure. Revoking a user's sessions as an administrator does not end their step-up grants yet; ADR-135 leaves that open.

The description of `classification.restricted_requires_mfa_stepup` in `docs/CONFIGURATION.md` does not mention this yet; it will be added when this note is folded in.
