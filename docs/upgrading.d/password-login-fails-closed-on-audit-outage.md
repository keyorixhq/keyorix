## The password-only login is refused while the audit log refuses its row

`POST /auth/login` for an account without a second factor now records its `auth.login` audit
row in the same transaction as the session. If the audit log cannot take the row (an audit
outage), the login is refused with the same `401 Invalid credentials` as a wrong password, and
the attempt counts toward the account lockout. Before, the session was issued and the row was
written afterwards, best-effort.

Logins with a second factor, a passkey or SSO already behaved this way, so during an audit outage
no new interactive login completes. Degraded break-glass (ADR-112 Amendment 6) is not a way in:
it is a role activation by a user who is already signed in. Sessions opened before the outage keep
working (`/auth/refresh` included), but an operator with no open session cannot sign in until the
audit log takes rows again.

What to do: nothing, unless you alert on `auth.login` rows. Each delivered password login still
writes exactly one `auth.login` row; it is now committed before the response is sent.
