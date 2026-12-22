package admin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// TestPlanLicenseClockReset covers every decision of `admin license-clock-reset`: lower a
// mark ahead of the clock to the clock, replace an unreadable one, and leave alone a mark
// that is absent or not ahead (the command never raises the mark).
func TestPlanLicenseClockReset(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		raw        string
		found      bool
		wantChange bool
		wantText   string
	}{
		{"no mark", "", false, false, "no licence clock mark is recorded"},
		{"mark behind the clock", now.Add(-time.Hour).Format(time.RFC3339Nano), true, false, "is not ahead of the host clock"},
		{"mark equal to the clock", now.Format(time.RFC3339Nano), true, false, "is not ahead"},
		{"mark three years ahead", now.Add(3 * 365 * 24 * time.Hour).Format(time.RFC3339Nano), true, true, "lowering the licence clock mark from 2030-"},
		{"unreadable mark", "garbage", true, true, "replacing an unreadable licence clock mark"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := planLicenseClockReset(tc.raw, tc.found, now)
			assert.Equal(t, tc.wantChange, p.change)
			assert.Contains(t, p.description, tc.wantText)
			assert.True(t, strings.HasPrefix(p.description, "keyorix-server admin license-clock-reset: "))
			assert.True(t, p.to.Equal(now))
		})
	}
}

// TestApplyLicenseClockReset_RealStorage: the reset writes the host clock over exactly the
// value it read; if the mark moved since (a replica still running) it refuses with nothing
// changed.
func TestApplyLicenseClockReset_RealStorage(t *testing.T) {
	db := sqlitetest.OpenWithDialector(t, "clock_reset_", sqlite.Open, &gorm.Config{})
	require.NoError(t, db.AutoMigrate(&models.SystemMetadata{}))
	st := storelib.NewLocalStorage(db)
	ctx := context.Background()
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	future := now.Add(400 * 24 * time.Hour).Format(time.RFC3339Nano)
	ok, err := st.CompareAndSetSystemMetadata(ctx, license.ClockMarkKey, "", false, future)
	require.NoError(t, err)
	require.True(t, ok)

	p := planLicenseClockReset(future, true, now)
	require.True(t, p.change)
	require.NoError(t, applyLicenseClockReset(ctx, st, p))
	v, _, err := st.GetSystemMetadata(ctx, license.ClockMarkKey)
	require.NoError(t, err)
	assert.Equal(t, now.Format(time.RFC3339Nano), v)

	// A plan made from a value that has since changed is refused.
	stale := planLicenseClockReset(future, true, now.Add(time.Minute))
	err = applyLicenseClockReset(ctx, st, stale)
	require.ErrorIs(t, err, errLicenseClockMarkMoved)
	v, _, _ = st.GetSystemMetadata(ctx, license.ClockMarkKey)
	assert.Equal(t, now.Format(time.RFC3339Nano), v, "a refused reset changes nothing")
}

// failingClockMarkStore fails every write.
type failingClockMarkStore struct{}

func (failingClockMarkStore) GetSystemMetadata(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func (failingClockMarkStore) CompareAndSetSystemMetadata(context.Context, string, string, bool, string) (bool, error) {
	return false, errors.New("disk full")
}

func TestApplyLicenseClockReset_WriteFaultIsAnError(t *testing.T) {
	p := planLicenseClockReset("garbage", true, time.Now())
	err := applyLicenseClockReset(context.Background(), failingClockMarkStore{}, p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disk full")
}
