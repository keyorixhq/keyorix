package core

// dynamic_lease_renew_log_redaction_test.go — SECRET-LOG-GUARDS-1 (INFOSEC-VERIFY-1
// follow-up): when a renewal's transaction fails after the target was renewed and
// the put-back to the old expiry fails too, RenewLease logs the target's error text
// ("renewal failed (...) but the target kept the new expiry ..."). That text comes
// from the backend client and can echo the admin DSN, a token or a credential, so
// it must reach the log redacted (ports.SanitizeErrorMessage, the helper the other
// log calls in dynamic_secrets.go use).
//
// This is a pin, not a fix: the call is already redacted. It fails if the log call
// is changed to print the raw error. What it does not prove: the helper redacts only
// the shapes it knows (URL userinfo, user:pass@, key=value credential fields); a
// bare token in free text is outside it. Only the PostgreSQL engine does network
// work in Renew (the others are no-ops); its errors come from pgx, whose connect
// and parse errors omit the password. This test stubs the engine, so it does not
// prove that pgx claim.

import (
	"bytes"
	"context"
	"errors"
	"log"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
)

// renewPutBackFailsEngine renews the target once (cancelling the request, so the
// renewal's transaction fails) and fails every later Renew, the put-back, with
// putBackErr.
type renewPutBackFailsEngine struct {
	*dynamictest.FakeEngine
	mu         sync.Mutex
	calls      int
	cancel     context.CancelFunc
	putBackErr error
}

func (e *renewPutBackFailsEngine) Renew(ctx context.Context, dsn, role string, expiry time.Time) error {
	e.mu.Lock()
	e.calls++
	first := e.calls == 1
	e.mu.Unlock()
	if first {
		e.cancel()
		return e.FakeEngine.Renew(ctx, dsn, role, expiry)
	}
	return e.putBackErr
}

// lockedLogBuffer is a log sink safe against the sweeper's concurrent writes.
type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRenewLease_FailedPutBackLogRedactsTheTargetError(t *testing.T) {
	const secret = "SENTINEL-renew-secret-5e2d81c7"

	rows := []struct {
		name string
		err  string
	}{
		{"URL userinfo DSN", "dial postgres://admin:" + secret + "@db.internal:5432/app: connection refused"},
		{"mysql native DSN", "invalid connection admin:" + secret + "@tcp(db.internal:3306)/app"},
		{"key=value password", "connect host=db.internal user=admin password=" + secret + " dbname=app: refused"},
		{"query-string token", "GET https://api.internal/renew?token=" + secret + ": 503"},
		{"access key field", "sts failed: access_key_id=" + secret + " not authorized"},
	}

	w := newGovWorld(t, newCTAReviewSQLite(t))
	cfg := w.dynConfig("renew-log-redaction")
	issued, err := w.c.IssueLease(w.ctx, cfg.ID, 60, w.f.adminID)
	require.NoError(t, err)

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			eng := &renewPutBackFailsEngine{
				FakeEngine: &dynamictest.FakeEngine{NativeExpiry: true},
				cancel:     cancel,
				putBackErr: errors.New(row.err),
			}
			w.c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return eng, nil })

			logs := &lockedLogBuffer{}
			prevW, prevF := log.Writer(), log.Flags()
			log.SetOutput(logs)
			t.Cleanup(func() { log.SetOutput(prevW); log.SetFlags(prevF) })

			_, err := w.c.RenewLease(ctx, issued.LeaseID, 3600, w.f.adminID)
			require.Error(t, err, "the request was cancelled before the renewal's transaction")
			require.Equal(t, 2, eng.calls, "the forward renewal and the put-back both reached the target")

			out := logs.String()
			require.Contains(t, out, "renewal failed", "the failed put-back must be logged at all")
			require.NotContains(t, out, secret, "the target's error text reached the log unredacted")
		})
	}
}
