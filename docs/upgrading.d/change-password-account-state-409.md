## `POST /auth/change-password` can answer 409

When a suspension or lock commits while a password change is being written, `POST /auth/change-password` now answers `409 Conflict` ("The account state changed while the password was being changed. The password was NOT changed.") instead of `400 Bad Request`. The password is unchanged in both cases. Clients that treated every non-2xx status other than 401, 403 and 503 as "bad input" should treat 409 as "the account is no longer in a state that allows the change"; retrying will not succeed until the account is active again.
