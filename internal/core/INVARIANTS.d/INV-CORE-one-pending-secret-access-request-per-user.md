- **INV-CORE-one-pending-secret-access-request-per-user** `RequestSecretAccess` leaves at most
  one pending request per (user, secret). As for project-role requests
  (INV-CORE-one-pending-project-access-request-per-user), the decision is taken inside the write
  transaction, after `LockUserForUpdate` on the requester's row, by re-listing the project's
  requests on the transaction's handle (`refuseIfSecretAccessPending`). The read before the
  transaction is only an early refusal. A loser answers `ErrSecretAccessRequestPending` (the
  same text as the early refusal, not wrapped as a create failure), writes no
  `access_request.secret_created` row and notifies no approver. Why: the check was a read
  followed by an insert in another transaction, so a burst of eight committed four pending rows,
  four audit rows and four rounds of approver notifications (#5968). Guard:
  `TestAccessRequestPendingRace_SQLite` / `_Postgres` (the secret interleaved and burst cases,
  which also count the notifications). Not verified: rows duplicated before this change are not
  collapsed.
