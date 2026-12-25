## SSO sessions can confirm a second factor for MFA-required projects

A project with `require_mfa` admits only a session that carries a second factor. Until now an SSO session could never carry one, so SSO users were refused on such projects even with TOTP or a passkey enrolled in Keyorix. Now the user confirms a factor Keyorix holds for the current session: an authenticator code on `POST /api/v1/auth/mfa/stepup` (the web app offers it on the refusal) or a passkey on `/api/v1/auth/webauthn/reauth/begin` and `/finish`. Only that session is marked, until it ends; a refresh keeps the mark. A recovery code does not mark the session. Each confirm writes an `auth.session_second_factor_confirmed` audit event; if that row cannot be written, the confirm fails and nothing is marked.

What you will see:

- The `ProjectMFARequired` message (HTTP 403, gRPC `PermissionDenied`) changed: it now names the two ways in (confirm for this session, or enrol first). Clients that match on the old exact text must match on the `ProjectMFARequired` code instead.
- `POST /api/v1/auth/mfa/stepup` from an account with no authenticator app enrolled answers HTTP 403 `SecondFactorNotEnrolled` (was 401). From an impersonation or setup-only session it answers 403 `SessionCannotConfirmSecondFactor`.
- A successful step-up or passkey re-authentication returns `data.session_second_factor` (true when the session was marked).

Nothing to configure. MFA done at the identity provider is still not trusted (no `amr`/`acr` setting). In a multi-replica deployment, another replica may refuse the confirmed session until its auth-cache entry expires (up to the cache TTL, 30 seconds by default); retrying succeeds.
