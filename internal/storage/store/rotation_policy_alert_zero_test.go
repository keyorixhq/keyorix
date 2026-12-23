package store

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// COMMUNITY-FIXES-3 item 5: alert_days_before 0 means 0. The column default of 7 used to
// replace an explicit 0 on insert (GORM omits a zero field that has a column default).
func TestCreateRotationPolicy_ExplicitZeroAlertDaysIsStoredAsZero(t *testing.T) {
	ls := newS26Store(t, &models.RotationPolicy{})
	ctx := context.Background()
	eid := uint(1)

	zero := &models.RotationPolicy{Name: "no-warning", Scope: "environment", EnvironmentID: &eid, IntervalDays: 30, AlertDaysBefore: 0, CreatedBy: "admin"}
	require.NoError(t, ls.CreateRotationPolicy(ctx, zero))
	assert.Equal(t, 0, zero.AlertDaysBefore, "the struct handed back reflects what was stored")

	got, err := ls.GetRotationPolicy(ctx, zero.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, got.AlertDaysBefore, "an explicit 0 must not be rewritten to the column default of 7")

	three := &models.RotationPolicy{Name: "three", Scope: "environment", EnvironmentID: &eid, IntervalDays: 30, AlertDaysBefore: 3, CreatedBy: "admin"}
	require.NoError(t, ls.CreateRotationPolicy(ctx, three))
	got, err = ls.GetRotationPolicy(ctx, three.ID)
	require.NoError(t, err)
	assert.Equal(t, 3, got.AlertDaysBefore, "a non-zero value is stored as given")
}
