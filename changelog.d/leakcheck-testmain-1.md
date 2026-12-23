### Testing
- Opt-in goroutine-leak gate for unit tests (`KX_LEAKCHECK=1`, Go 1.27 `goroutineleak` profile plus `go.uber.org/goleak`), wired into ten test packages through `internal/testutil/leakcheck`. Default test behaviour is unchanged. See `docs/testing/leakcheck.md`.
