- **INV-CORE-one-pending-project-access-request-per-user** `RequestProjectAccess` leaves at most
  one pending project-role request (`SecretID == nil`) per (user, project). The decision is taken
  inside the write transaction, after `LockUserForUpdate` on the requester's row, by re-listing
  the project's requests on the transaction's handle; the read before the transaction is only an
  early refusal. A loser answers `ErrProjectAccessRequestPending` (the same text as the early
  refusal, not wrapped as a create failure), writes no `access_request.created` row and sends no
  notification. A pending secret-scoped request (`SecretID` set) does not block a project-role
  request and keeps its own rule in `RequestSecretAccess`. Why: the rule was a read followed by an
  insert in another transaction, so concurrent requests each passed it and each notified the
  admins (#5781). No unique index backs the rule: a database that already holds duplicate pending
  rows could not take one without deleting or re-stating a request, or failing the server start.
  Guard: `TestAccessRequestPendingRace_SQLite` / `_Postgres` (one request commits between the
  early read and the transaction; a burst of eight over two connection pools; secret-scoped
  independence) and the `access-request-create-dup` register of `TestConcurrentPairsLinearizable`
  under `-race`. Not verified: rows that were duplicated before this change are not collapsed.
