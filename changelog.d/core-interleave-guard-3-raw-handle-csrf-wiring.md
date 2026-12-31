### Internal

- `server/http/csrf_wiring.go` (new with the session-bound CSRF protection) is now listed in the raw storage handle allowlist and in `docs/raw-storage-handle-callsites.md`, so `TestRawStorageHandleUsesAreAllowlisted` has no finding on main. The `authcache-invalidate-clear-noop` oracle plant is re-cut against the current `server/middleware/auth.go`; `check-patches.sh` reports 0 stale.
