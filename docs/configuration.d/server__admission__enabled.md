### `server.admission.enabled`

`server.admission.enabled` (bool, default `false`) turns on the per-replica limit on how many
authenticated API requests one server works on at once (ADR-142), shared by the HTTP API and gRPC.
Off, the server behaves exactly as before.

```yaml
server:
  admission:
    enabled: true
    max_in_flight: 64
```

When it is on, a request over the limit waits up to `server.admission.max_wait` for a slot and is
otherwise refused: REST answers `503` with `Retry-After` and a fixed `Overloaded` body, gRPC answers
`Unavailable` with a `retry-after` trailer. A refused request runs no handler and writes nothing, so a
retry is always safe. An admitted request is never cut short by the limit.

Never refused: revocations and other operations that narrow access (session, token and share
revocation, suspensions, member and role removal, end-impersonation) and break-glass. Outside the
limit entirely: health and readiness probes, `/metrics`, `/auth/*` and unauthenticated requests. A
caller over its own rate limit gets `429` before it reaches the limit and takes no slot.

There is no default `max_in_flight` yet, so enabling the limit requires setting it; the server
refuses to start otherwise.
