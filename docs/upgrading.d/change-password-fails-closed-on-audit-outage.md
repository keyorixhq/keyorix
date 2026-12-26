## A password change is refused while the audit log refuses its row

`POST /auth/change-password` now records its `auth.password_changed` audit row in the same
transaction as the new password hash and the end of the caller's other sessions. If the audit log
cannot take the row (an audit outage), the request answers `503 audit_unavailable` with a
`Retry-After` header and the message "could not record the change in the audit log; nothing was
changed, retry". Nothing changes: the old password stays valid, a pending password-reset
restriction stays, and the caller's other sessions keep working. Before, the password was changed
and the other sessions ended first, and the row was written afterwards, best-effort; during an
outage the change succeeded with no audit row.

A wrong current password is still answered `401` and a password the policy refuses (too short,
reused) still `400`, outage or not; the `503` comes only after the current password matched.

What to do: nothing, unless a script or an account-recovery runbook changes passwords and treats
any non-200 answer as final. Retry a `503 audit_unavailable` once the audit log takes rows again;
the same request then succeeds. A user who must
change a password during the outage (for example after a forced reset) cannot until it ends.
Each delivered change still writes exactly one `auth.password_changed` row, now committed before
the response is sent.
