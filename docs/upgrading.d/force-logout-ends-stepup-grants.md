## Admin force-logout ends MFA step-up grants; a step-up needs its session live

Two behaviour changes, both under ADR-135 D3:

- `POST /api/v1/users/{id}/revoke-sessions` (admin force-logout) now also deletes every MFA
  step-up grant of the user, the restricted-secret read grant and the re-authentication grant.
  Before, the grants survived for the rest of their window (15 minutes by default) and a
  personal access token of the user could still read restricted secrets. After a force-logout
  the user, or a token of the user, needs a new step-up before the next restricted read. If the
  grant delete fails, the sessions are kept and the request answers 500; retry it. The
  `account.sessions_revoked` audit description now ends with "their step-up grants were ended".
- A step-up with a recovery code presented through a session (`POST /api/v1/auth/mfa/stepup`)
  is refused when that session was logged out or force-logged-out while the code was being
  checked. A TOTP code or a passkey presented this way was already refused (the session stamp
  failed). The client sees the same answer as for a wrong code, the attempt counts toward the
  step-up lockout like one, the recovery code is spent, and the denial is audited as
  `mfa.error` with the cause in the server log. Step-ups by a personal access token or API key
  carry no session and are unchanged.

No configuration is involved and nothing has to be done on upgrade. Scripts that read the
`account.sessions_revoked` description verbatim need the new wording.
