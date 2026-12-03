package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
)

// renewRecordingEngine cancels the request context right after the first (forward)
// Renew, the way a client hanging up mid-renewal does, and then behaves like a real
// driver: any later Renew on a cancelled context fails without reaching the target.
// It records what the target was last set to.
type renewRecordingEngine struct {
	*dynamictest.FakeEngine
	cancel context.CancelFunc

	mu       sync.Mutex
	calls    int
	onTarget time.Time // the expiry the target currently holds
	putBack  error     // result of the second Renew
}

func (e *renewRecordingEngine) Renew(ctx context.Context, dsn, role string, exp time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	if e.calls > 1 {
		if err := ctx.Err(); err != nil {
			e.putBack = err
			return err
		}
	}
	if err := e.FakeEngine.Renew(ctx, dsn, role, exp); err != nil {
		return err
	}
	e.onTarget = exp
	if e.calls == 1 {
		e.cancel()
	}
	return nil
}

// #4970: a renewal that fails because the request was cancelled must still put the
// target back to the expiry on record. The put-back used the request context, which
// was already dead, so it failed at once and a native-expiry backend kept the new
// (later) expiry while the lease row kept the old one.
func TestDynamicSecrets_RenewPutBackSurvivesCancelledRequestContext(t *testing.T) {
	t.Parallel()
	c, _, fake, _ := newDynamicTestCore(t)
	fake.NativeExpiry = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := &renewRecordingEngine{FakeEngine: fake, cancel: cancel}
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return eng, nil })
	cfg := mkConfig(t, c, context.Background())
	issued, err := c.IssueLease(context.Background(), cfg.ID, 0, 7)
	require.NoError(t, err)

	_, err = c.RenewLease(ctx, issued.LeaseID, 7200, 7)
	require.Error(t, err, "the renewal failed: its request was cancelled before the transaction")

	eng.mu.Lock()
	defer eng.mu.Unlock()
	require.Equal(t, 2, eng.calls, "renew, then the put-back")
	assert.NoError(t, eng.putBack, "the put-back must not run on the cancelled request context")
	assert.Equal(t, issued.ExpiresAt.UTC(), eng.onTarget.UTC(), "the target is back on the expiry on record")
}
