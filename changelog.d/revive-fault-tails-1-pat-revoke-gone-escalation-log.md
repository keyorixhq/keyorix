### Fixed

- `DELETE /api/v1/auth/tokens/{id}` answers 404 (the uniform personal-access-token not-found) when the token is deleted between the ownership read and the revoke write (retention purge, an out-of-band delete); it used to surface as a failed write (HTTP 500). The token is still evicted from the auth cache.
- Alert escalation logs the driver cause when a policy channel cannot be read from storage. Since the storage read-fault classification the channel lookup returned only the fixed client-safe sentence, so the server log lost the cause. The unreadable channel still gets no delivery and the alert is not counted as escalated.

### Testing

- `TestRevokeOwnPAT_DeletedMidRevokeIsNotFound` (SQLite and Postgres), `TestRevokePersonalAccessToken_NoRowIsTypedNotFound`, `TestRevokePAT_DeletedMidRevokeIs404` and `TestRunAlertEscalation_ChannelReadFaultLogsCauseAndDoesNotEscalate` fail at the previous main and pass with the change.
