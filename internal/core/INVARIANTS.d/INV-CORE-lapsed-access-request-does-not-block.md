- **INV-CORE-lapsed-access-request-does-not-block** A request still stored as pending whose
  `ExpiresAt` has passed does not block a new request of the same shape, in either
  `RequestProjectAccess` or `RequestSecretAccess`, early or inside the transaction
  (`refusePendingAccessRequest`, with the same test as the core `ListAccessRequests`: now after
  `ExpiresAt`). The transaction that creates the new request records the lapsed one as expired
  (`expireOverdueAccessRequests`), the same state-only transition the other expiry sites write,
  and conditional on the row still being pending. The lapsed request keeps its creation audit
  row, and only the new request writes one. Why: the storage read returns rows as stored, and
  only the core `ListAccessRequests` flipped an overdue row, so a lapsed request answered "already
  pending" until somebody listed the project (#5969). No background job is needed, because the
  check itself judges expiry. Guard: `TestAccessRequestPendingRace_SQLite` / `_Postgres` (the
  two "lapsed pending ... does not block" cases).
