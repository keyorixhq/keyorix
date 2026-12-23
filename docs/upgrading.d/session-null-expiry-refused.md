## A session row without an expiry is refused

A `sessions` row whose `expires_at` is NULL used to authenticate with no end, and kept a cached login alive. It is now refused as expired: the request gets HTTP 401 (gRPC `Unauthenticated`) and the user signs in again. Keyorix itself always sets `expires_at` when it opens, rotates or refreshes a session, so only a row written or edited outside Keyorix (a manual SQL edit, an external import) is affected.

`CleanupExpiredSessions` deletes rows with `expires_at` in the past and never matches a NULL row, so such rows stay in the table. They authorize nothing; to remove them, run `DELETE FROM sessions WHERE expires_at IS NULL;`.

A cached login is also no longer kept alive by a session row that belongs to a different user than the cached one: the request gets 401 "Invalid or expired token" and the cache entry is dropped.
