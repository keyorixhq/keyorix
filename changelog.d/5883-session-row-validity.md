### Security

- A session row with no `expires_at` is refused as expired instead of authenticating
  without end, on the database path and on the auth-cache hit path (#5786). The auth-cache
  hit also treats a session row that belongs to another user than the cached one as not
  live (#5785). Keyorix never writes such rows itself; see the upgrade note
  "A session row without an expiry is refused".
