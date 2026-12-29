### Fixed

- Audit chain: a retention purge after a segment restart no longer leaves the chain
  permanently broken. The purge removes a closed segment whole or not at all, and the
  online verifier and `keyorix-auditverify` apply a purged break by the same rule, so a
  purged closed segment (with or without its genesis row) still reads `restarted` (#6099).
- Audit chain: a missing, garbled or discontinued verification state is no longer read as
  an unfinished segment restart; `admin audit restart-chain --resume-seal` refuses over it,
  and refuses when any signed checkpoint (not only the newest row) or the high-water mark
  certifies more rows than the chain now holds. `keyorix-auditverify` names the
  `--resume-seal` digest by the same rule, also after a server saved the unfinished restart
  as the state's seal discontinuity (#6098).
- Audit integrity notice: a malformed seal line gives the "cannot be authenticated"
  notice, and `GET /api/v1/audit/verify` sets `reason` for a `restarted` chain (#6100).
- `rotate-kek`: the audit key change resolves `storage.database.path` (a `file:` URI or a
  DSN suffix) to the file the server opens before it derives the host witness path, as
  the server does; the guard allowance that covered the raw call site is removed (#6165).
