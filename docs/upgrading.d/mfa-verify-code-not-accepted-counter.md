## A refused second-factor code now says how many attempts are left

`POST /auth/mfa/verify` (the TOTP or recovery code after the password) used to refuse with
`401 Invalid or expired code`. It now refuses with `401 Code not accepted.`, followed by the
account's lockout status:

- with attempts to spare: `Code not accepted. 4 attempts left before sign-in to this account is
  locked for 1 minute.`, and `details` carries `attempts_remaining` and `lockout_seconds`;
- once the account is locked: `Code not accepted. Sign-in to this account is locked; try again in
  1 minute.`, with a `Retry-After` header (seconds) and `details` carrying `retry_after_seconds`
  (and `locked_until` when the lock is stored).

The wording does not say the code was wrong, because a correct code whose login could not be
recorded (an audit outage) gets the same answer. The status is shown only on this step, which is
reached after the password was verified; `POST /auth/login` still answers an unknown user, a wrong
password and a locked account with the same `Invalid credentials`. With
`security.login_lockout.insecure_disable_login_lockout: true` there is nothing to count, and the
answer is the plain `Code not accepted.` with no `details` and no `Retry-After`.

What to do: a script or client that matched the text `Invalid or expired code` must match the
`401` status (or `Code not accepted`) instead. The `keyorix` CLI prints the server's message.
