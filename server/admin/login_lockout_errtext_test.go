package admin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
)

// errtextCanary stands for credential, DSN or attacker-controlled bytes a storage
// driver error can quote (KFZ-2026-206 class). It must reach the operator's log and the
// command's returned error, never the admin.login_lockout_clear_failed audit row.
const errtextCanary = "CANARY-pgx-dsn-password-s3cr3t"

// canaryFaultStorage fails the account lockout clear with an error that carries the canary.
type canaryFaultStorage struct {
	*storelib.LocalStorage
}

func (s *canaryFaultStorage) UpdateLoginLockoutState(context.Context, uint, int, *time.Time, *time.Time, int) error {
	return errors.New("driver: could not connect to postgres://keyorix:" + errtextCanary + "@db.internal/keyorix")
}

func clearFailedEvent(t *testing.T, st *storelib.LocalStorage) models.AuditEvent {
	t.Helper()
	var ev models.AuditEvent
	require.NoError(t, st.DB().Where("event_type = ?", "admin.login_lockout_clear_failed").First(&ev).Error)
	require.NotNil(t, ev.Success)
	assert.False(t, *ev.Success)
	return ev
}

// TestClearLoginLockout_FailureRowCarriesNoErrorText: the failure event names which step
// failed in fixed words; the cause (a driver error that can quote a DSN) stays in the
// operator's log and in the error the command returns to the operator.
func TestClearLoginLockout_FailureRowCarriesNoErrorText(t *testing.T) {
	t.Run("account clear fails", func(t *testing.T) {
		db, st := newClearLockoutTestDB(t)
		faulty := &canaryFaultStorage{LocalStorage: st}

		_, err := performClearLoginLockout(context.Background(), db, faulty, "", "alice@example.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), errtextCanary, "the operator still gets the cause on the console")

		ev := clearFailedEvent(t, st)
		assert.NotContains(t, ev.Description, errtextCanary, "audit row must not quote the driver error")
		assert.NotContains(t, ev.Description, "postgres://")
		assert.Contains(t, ev.Description, "FAILED")
		assert.Contains(t, ev.Description, "account lockout", "the row names the step that failed")
	})

	t.Run("IP budget clear fails", func(t *testing.T) {
		db, st := newClearLockoutTestDB(t)
		// A real driver error: the statement fails because the table is gone, and the
		// driver text names it. The row must say the step, not the driver's words.
		require.NoError(t, db.Migrator().DropTable(&models.LoginAttempt{}))

		_, err := performClearLoginLockout(context.Background(), db, st, "203.0.113.9", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "login_attempts", "the operator still gets the cause on the console")

		ev := clearFailedEvent(t, st)
		assert.NotContains(t, ev.Description, "login_attempts", "audit row must not quote the driver error")
		assert.NotContains(t, ev.Description, "no such table")
		assert.Contains(t, ev.Description, "FAILED")
		assert.Contains(t, ev.Description, "IP", "the row names the step that failed")
	})
}
