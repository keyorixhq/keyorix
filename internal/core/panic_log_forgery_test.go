package core

// panic_log_forgery_test.go — SEC-LOG-PANIC-1 (#5324),
// INV-CORE-recovered-value-one-line.
//
// A recovered panic value can carry text from outside the process, so rendering it with a
// bare %v let a newline in it start a log line of its own, including a fake "SECURITY:"
// one. Three representative sites, one per shape of use: a best-effort log, an error that
// wraps the value, and a fail-closed path that does both. The sweep over every site is
// guards.TestRecoveredValueIsRenderedOnOneLine.

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// forgedPanic is a panic value whose second line impersonates a log line.
const forgedPanic = "boom\nSECURITY: forged line, an operator would act on this"

// requireNoForgedLine fails when out holds a line that starts with the forged text, and
// when the escaped form is absent (the site did not log the value at all, so the test
// would pass for the wrong reason).
func requireNoForgedLine(t *testing.T, out string) {
	t.Helper()
	require.Contains(t, out, `boom\nSECURITY: forged`, "the panic text is logged escaped, on its own line:\n%s", out)
	for line := range strings.SplitSeq(out, "\n") {
		assert.False(t, strings.HasPrefix(line, "SECURITY: forged"), "a log line was forged from the panic value:\n%s", out)
	}
}

// Best-effort log: the cache evictor panics after the primary operation committed.
func TestRecoveredValue_BestEffortLogIsOneLine(t *testing.T) {
	c := &KeyorixCore{userTokenCacheEvictor: func(uint) { panic(forgedPanic) }}
	var ok bool
	out := captureLog(t, func() { ok = c.evictUserTokenCache(7) })
	assert.False(t, ok)
	requireNoForgedLine(t, out)
}

// Wrapped error: the value is part of the error text a caller logs or shows.
func TestRecoveredValue_WrappedErrorIsOneLine(t *testing.T) {
	var err error
	out := captureLog(t, func() {
		err = refreshStorageCall("GetSession", func() error { panic(forgedPanic) })
	})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\n", "the error text must stay on one line")
	assert.Contains(t, err.Error(), `boom\nSECURITY: forged`)
	requireNoForgedLine(t, out)
}

// Fail-closed path: a write panics after the credential matched; the login is denied
// (ErrLoginWritePanicked) and neither the log nor the error text may carry a forged line.
func TestRecoveredValue_FailClosedPathIsOneLine(t *testing.T) {
	st := hooked(new(MockStorage), &storeHooks{
		MarkTOTPStepUsed: func(storage.Storage, context.Context, uint, int64) (bool, error) {
			panic(forgedPanic)
		},
	})
	c := &KeyorixCore{storage: st}
	var (
		fresh bool
		err   error
	)
	out := captureLog(t, func() { fresh, err = c.markTOTPStepUsedAfterMatch(context.Background(), 7, 1) })
	assert.False(t, fresh, "a panicked write never counts as a fresh code")
	require.ErrorIs(t, err, ErrLoginWritePanicked)
	assert.NotContains(t, err.Error(), "\n", "the error text must stay on one line")
	requireNoForgedLine(t, out)
}

// Wrapped error of the setup-session purge: the value is part of the error text the caller
// logs with a plain %v.
func TestRecoveredValue_SetupSessionPurgeErrorIsOneLine(t *testing.T) {
	st := hooked(new(MockStorage), &storeHooks{
		WithTransaction: func(storage.Storage, context.Context, func(storage.Storage) error) error {
			panic(forgedPanic)
		},
	})
	c := &KeyorixCore{storage: st}
	settle, err := c.endSetupSessionsOwingRow(context.Background(), 7, "desc")
	require.Error(t, err)
	assert.Nil(t, settle)
	assert.NotContains(t, err.Error(), "\n", "the error text must stay on one line")
	assert.Contains(t, err.Error(), `boom\nSECURITY: forged`)
}

// Best-effort log: owing the row of an external effect panics after the effect happened.
func TestRecoveredValue_OweRowOfExternalEffectLogIsOneLine(t *testing.T) {
	st := hooked(new(MockStorage), &storeHooks{
		WithTransaction: func(storage.Storage, context.Context, func(storage.Storage) error) error {
			panic(forgedPanic)
		},
	})
	c := &KeyorixCore{storage: st}
	event := &models.AuditEvent{EventType: "dynamic_secret.lease_revoked", Description: "lease revoked"}
	out := captureLog(t, func() { c.oweRowOfExternalEffect(context.Background(), event) })
	requireNoForgedLine(t, out)
}
