package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// TestCopySecret_OutsideScheduleSourceKeepsItsOwnRefusal: ErrAccessOutsideSchedule
// matches ErrPermissionDenied, and CopySecret folds that into not-found. The
// schedule is checked after the read permission was granted, so the refusal must
// still come back as itself (not as the not-found a missing source gets).
func TestCopySecret_OutsideScheduleSourceKeepsItsOwnRefusal(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}, &models.SecretVersion{}, &models.User{}, &models.Project{}, &models.Environment{}, &models.AuditEvent{}, &models.SecretAccessLog{}, &models.ShareRecord{}, &models.AccessRequest{}, &models.SecretACL{}, &models.Group{}, &models.UserGroup{}, &models.UserRole{}, &models.SecretAccessSchedule{}))
	require.NoError(t, db.Create(&models.User{ID: 1, Username: "owner", Email: "o@t.com"}).Error)

	c := &KeyorixCore{storage: store.NewLocalStorage(db), now: time.Now}
	ctx := context.Background()
	p, _ := c.storage.CreateProject(ctx, &models.Project{Name: "p"})
	staging, _ := c.storage.CreateEnvironment(ctx, &models.Environment{Name: "staging", ProjectID: p.ID})
	prod, _ := c.storage.CreateEnvironment(ctx, &models.Environment{Name: "production", ProjectID: p.ID})
	require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 1, ProjectID: p.ID}).Error)
	grantGateHolder(t, db, 1, Scope{ProjectID: p.ID}, permSecretsWrite)

	src, err := c.CreateSecret(ctx, &CreateSecretRequest{
		Name: "db-url", Value: []byte("postgres://secret"), ProjectID: p.ID, EnvironmentID: staging.ID,
		Type: "generic", Classification: "internal", CreatedBy: "owner", OwnerID: 1,
	})
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.SecretAccessSchedule{
		SecretNodeID: src.ID, AllowedDays: allowedDaysExcludingToday(), StartHour: 0, EndHour: 24, Timezone: "UTC",
	}).Error)

	_, err = c.CopySecret(ctx, src.ID, prod.ID, "", "owner", 1, "", "")
	require.ErrorIs(t, err, ErrAccessOutsideSchedule)
	require.ErrorIs(t, err, ErrPermissionDenied)
	require.False(t, storage.IsSecretNotFound(err), "must not be folded into not-found: %v", err)
}
