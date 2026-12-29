# Raw storage handle call sites: `(*core.KeyorixCore).Storage()`

Audit for issue #6184 (AUTHZ-RAW-STORAGE-AUDIT-1). `(*KeyorixCore).Storage()`
(`internal/core/service.go`) returns the raw `storage.Storage` handle. A read or write
through it skips every authorization the core applies, so each production use must
either run outside any request (INFRA) or run on a request path after an authorizer
that has already refused a caller without the permission (REQUEST-PATH).

This table is kept true by `TestRawStorageHandleUsesAreAllowlisted`
(`server/http/raw_storage_handle_allowlist_guard_test.go`): it fails when a production
file outside the allowlist uses the method, when an allowlisted file's number of uses
changes, and when an entry names a file that no longer uses it. The allowlist is one
file per entry, `server/http/raw_storage_handle_allow_entry_<slug>_test.go`, each with
its class and reason. **A new use needs a row here and an entry there.**

## 1. Count

Counted with `go/types`, not text search: a use is any selector whose object is the
method `Storage` of the named type `internal/core.KeyorixCore`, so calls, method values
and calls through renamed imports or local variables all count, and other types'
`Storage()` methods and comments do not. Scope: non-test files of the root module.

| | Count |
|---|---|
| Uses | **59** |
| Files | **41** |
| Of which `internal/` | 1 (`internal/encryptionops`) |
| Of which `server/` (excluding `server/middleware`) | 51 (gRPC 10, HTTP handlers 15, scheduler/boot/shutdown 26) |
| Of which `server/middleware` | 7 |
| Interface types declaring a `Storage()` method that a `*KeyorixCore` is called through | 0 |

The 59/41 total in the issue is right; its breakdown is not. `internal/core/authz.go:254`
is a comment, not a call (a grep false positive), and `server/` holds 26
scheduler/boot/shutdown uses, not "21+". A plain `rg '\.Storage\(\)'` over non-test
files finds 63 matches because it also counts that comment, other types' `Storage()`
methods and a comment in `scripts/analysis`.
