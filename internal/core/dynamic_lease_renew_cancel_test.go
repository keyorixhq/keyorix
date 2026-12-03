package core

// dynamic_lease_renew_cancel_test.go — #4970: when a renewal's transaction fails
// after the target was already renewed, RenewLease puts the target back to the
// expiry on record. That put-back used the request context, so a client that
// cancelled (the likeliest reason the transaction failed) made it fail too and
// the target kept the extended expiry. Red on main: the put-back never reached
// the target.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// cancelAfterRenewEngine is a native-expiry fake whose Renew honours ctx like a
// real target round trip, records the expiry it set, and cancels the request
// right after the first (forward) renewal reached the target.
type cancelAfterRenewEngine struct {
	*dynamictest.FakeEngine
	mu       sync.Mutex
	cancel   context.CancelFunc
	expiries []time.Time
}

func (e *cancelAfterRenewEngine) Renew(ctx context.Context, dsn, role string, expiry time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	e.expiries = append(e.expiries, expiry)
	first := len(e.expiries) == 1
	e.mu.Unlock()
	if first {
		e.cancel()
	}
	return e.FakeEngine.Renew(ctx, dsn, role, expiry)
}

func TestRenewLease_CancelledRequestStillPutsTheTargetBack(t *testing.T) {
	w := newGovWorld(t, newCTAReviewSQLite(t))
	cfg := w.dynConfig("renew-cancel")
	issued, err := w.c.IssueLease(w.ctx, cfg.ID, 60, w.f.adminID)
	require.NoError(t, err)
	var before models.DynamicSecretLease
	require.NoError(t, w.f.dbA.Where("lease_id = ?", issued.LeaseID).First(&before).Error)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := &cancelAfterRenewEngine{FakeEngine: &dynamictest.FakeEngine{NativeExpiry: true}, cancel: cancel}
	w.c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return eng, nil })

	_, err = w.c.RenewLease(ctx, issued.LeaseID, 3600, w.f.adminID)
	require.Error(t, err, "the request was cancelled before the renewal's transaction")

	var after models.DynamicSecretLease
	require.NoError(t, w.f.dbA.Where("lease_id = ?", issued.LeaseID).First(&after).Error)
	require.WithinDuration(t, before.ExpiresAt, after.ExpiresAt, time.Second, "the failed renewal must not change the expiry on record")

	eng.mu.Lock()
	got := append([]time.Time(nil), eng.expiries...)
	eng.mu.Unlock()
	t.Logf("expiries set on the target: %v (on record: %v)", got, before.ExpiresAt)
	require.Len(t, got, 2, "#4970: the put-back to the old expiry never reached the target after the client cancelled")
	require.WithinDuration(t, before.ExpiresAt, got[1], time.Second, "the target must end at the expiry on record")
}
