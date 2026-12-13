package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// CONFIG-CLOCK-TAILS-2: CreateRiskException stores created_at and expires_at in UTC
// (OCT-2 P11), but ApproveRiskException and RevokeRiskException stamped approved_at and
// revoked_at with c.now() as it came, so a host in a non-UTC zone wrote "+1300" text
// next to the UTC text of the other columns. The clock here carries Pacific/Auckland,
// the zone a host with TZ=Pacific/Auckland reads time.Now() in.
func aucklandClock(t *testing.T) (func() time.Time, time.Time) {
	t.Helper()
	nz, err := time.LoadLocation("Pacific/Auckland")
	require.NoError(t, err)
	instant := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	return func() time.Time { return instant.In(nz) }, instant
}

func requireUTCStamp(t *testing.T, got *time.Time, instant time.Time) {
	t.Helper()
	require.NotNil(t, got)
	require.True(t, got.Equal(instant), "the instant is unchanged: %s", got)
	require.Equal(t, time.UTC, got.Location(), "the stamp is written in UTC, not %s", got.Location())
}

func TestApproveRiskExceptionStampsApprovedAtInUTC(t *testing.T) {
	t.Parallel()
	clock, instant := aucklandClock(t)
	store := new(MockStorage)
	stubActiveActors(store)
	store.On("GetRiskException", mock.Anything, uint(5)).Return(&models.RiskException{ID: 5, Title: "x", CreatedBy: 9, ExpiresAt: instant.Add(24 * time.Hour)}, nil)
	var written *models.RiskException
	store.On("ApproveRiskExceptionIfPending", mock.Anything, mock.MatchedBy(func(e *models.RiskException) bool {
		written = e
		return true
	})).Return(true, nil)
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)

	c := &KeyorixCore{storage: store, now: clock}
	require.NoError(t, c.ApproveRiskException(context.Background(), 3, false, 5))
	require.NotNil(t, written)
	requireUTCStamp(t, written.ApprovedAt, instant)
}

func TestRevokeRiskExceptionStampsRevokedAtInUTC(t *testing.T) {
	t.Parallel()
	clock, instant := aucklandClock(t)
	store := new(MockStorage)
	stubActiveActors(store)
	store.On("GetUserRoleIDsAt", mock.Anything, uint(3), Scope{}).Return([]uint{}, nil)
	store.On("GetUserGroupRoleIDsAt", mock.Anything, uint(3), Scope{}).Return([]uint{}, nil)
	store.On("GetRiskException", mock.Anything, uint(5)).Return(&models.RiskException{ID: 5, Title: "x", CreatedBy: 3}, nil)
	var written *models.RiskException
	store.On("RevokeRiskExceptionIfNotRevoked", mock.Anything, mock.MatchedBy(func(e *models.RiskException) bool {
		written = e
		return true
	})).Return(true, nil)
	store.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)

	c := &KeyorixCore{storage: store, now: clock}
	require.NoError(t, c.RevokeRiskException(context.Background(), 3, 5))
	require.NotNil(t, written)
	requireUTCStamp(t, written.RevokedAt, instant)
}
