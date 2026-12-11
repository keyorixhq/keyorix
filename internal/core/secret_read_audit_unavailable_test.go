// secret_read_audit_unavailable_test.go — FIX-AUDIT-OUTAGE-CONNECT-READ-1 (G10 of the
// ADR-112 audit sweep): a value read whose secret.read row cannot be written is an
// audit outage, not an internal error. LogSecretReadWithProject returns an error that
// unwraps to ErrMutationAuditUnavailable, so every transport answers it like every other
// audit refusal (REST 503 audit_unavailable + Retry-After, gRPC Unavailable) instead of
// a bare 500 / Internal. Red before the fix: the raw storage error came back unwrapped.
package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/sqlitetest"
)

// secretReadAuditBackends runs fn on a migrated SQLite database and on a migrated
// Postgres database (skipped when KEYORIX_TEST_PG_DSN is unset), each holding one
// secret, with a core whose LogAuditEventWithAccessLog refuses secret.read while
// *refuse is true.
func secretReadAuditBackends(t *testing.T, fn func(t *testing.T, c *KeyorixCore, db *gorm.DB, secret *models.SecretNode, refuse *bool)) {
	run := func(t *testing.T, db *gorm.DB) {
		local := store.NewLocalStorage(db)
		p := &models.Project{Name: "g10-proj"}
		require.NoError(t, db.Create(p).Error)
		env := &models.Environment{ProjectID: p.ID, Name: "g10-env"}
		require.NoError(t, db.Create(env).Error)
		s, err := local.CreateSecret(t.Context(), &models.SecretNode{
			Name: "g10-secret", ProjectID: p.ID, EnvironmentID: env.ID, Type: "password",
			IsSecret: true, Status: "active", CreatedAt: time.Now(), UpdatedAt: time.Now(),
		})
		require.NoError(t, err)
		refuse := false
		c := NewKeyorixCore(storagetest.Hooked(local, &storagetest.StoreHooks{
			LogAuditEventWithAccessLog: func(next corestorage.Storage, ctx context.Context, e *models.AuditEvent, al *models.SecretAccessLog) error {
				if refuse && e.EventType == "secret.read" {
					return assert.AnError
				}
				return next.LogAuditEventWithAccessLog(ctx, e, al)
			},
		}))
		fn(t, c, db, s, &refuse)
	}
	t.Run("sqlite", func(t *testing.T) {
		db := sqlitetest.Open(t, "kxg10read_")
		require.NoError(t, db.AutoMigrate(kxstorage.AllModels()...))
		run(t, db)
	})
	t.Run("postgres", func(t *testing.T) {
		run(t, pgOpen(t, pgMigratedDatabaseDSN(t, pgTestDSN(t))))
	})
}

func countSecretReadRows(t *testing.T, db *gorm.DB, secretID uint) (audits, accessLogs int64) {
	t.Helper()
	require.NoError(t, db.Model(&models.AuditEvent{}).
		Where("event_type = ? AND secret_node_id = ?", "secret.read", secretID).Count(&audits).Error)
	require.NoError(t, db.Model(&models.SecretAccessLog{}).
		Where("secret_node_id = ? AND action = ?", secretID, "read").Count(&accessLogs).Error)
	return audits, accessLogs
}

func TestLogSecretReadWithProject_RefusedRowIsAuditUnavailable(t *testing.T) {
	secretReadAuditBackends(t, func(t *testing.T, c *KeyorixCore, db *gorm.DB, s *models.SecretNode, refuse *bool) {
		*refuse = true
		err := c.LogSecretReadWithProject(t.Context(), 1, s.ID, s.ProjectID, "alice", s.Name, "10.0.0.1", "ua")
		require.Error(t, err, "a refused secret.read row must fail the read")
		assert.True(t, errors.Is(err, ErrMutationAuditUnavailable),
			"a refused secret.read row is an audit outage (503 / Unavailable), got %v", err)
		audits, logs := countSecretReadRows(t, db, s.ID)
		assert.Zero(t, audits, "a refused read leaves no secret.read row")
		assert.Zero(t, logs, "a refused read leaves no access-log row")

		// With the audit log back, the same call records exactly one row of each.
		*refuse = false
		require.NoError(t, c.LogSecretReadWithProject(t.Context(), 1, s.ID, s.ProjectID, "alice", s.Name, "10.0.0.1", "ua"))
		audits, logs = countSecretReadRows(t, db, s.ID)
		assert.EqualValues(t, 1, audits)
		assert.EqualValues(t, 1, logs)
	})
}

// The client-facing message is the read's own sentence, never the storage cause.
func TestLogSecretReadWithProject_RefusedRowCarriesNoDriverTextInItsMessage(t *testing.T) {
	secretReadAuditBackends(t, func(t *testing.T, c *KeyorixCore, _ *gorm.DB, s *models.SecretNode, refuse *bool) {
		*refuse = true
		err := c.LogSecretReadWithProject(t.Context(), 1, s.ID, s.ProjectID, "alice", s.Name, "", "")
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrMutationAuditUnavailable), "got %v", err)
		// The wrapped cause stays in the server log only: it must not be unwrappable
		// into a storage classification that a transport would answer first.
		assert.False(t, errors.Is(err, assert.AnError), "the storage cause must not be in the error chain")
	})
}
