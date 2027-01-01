## Revoke, suspend and logout have their own per-principal request budget

The per-principal request budget (`server.http.ratelimit`, `server.grpc.ratelimit`)
now keeps a second bucket per principal for narrowing operations: revoking a
token, session, share, ACL entry or lease, suspending a user or secret, removing
a role grant or group member, and ending an impersonation (the full list is the
narrowing class of ADR-142, `internal/admission/classes.go`). A caller who has
spent its budget on reads and gets 429 can still revoke.

What changes for you: one principal can now make up to twice the configured
burst of requests in a short window, half of them only narrowing operations. The
rate and burst keys are unchanged and apply to each bucket. Nothing to do on
upgrade; break-glass requests stay on the shared bucket.
