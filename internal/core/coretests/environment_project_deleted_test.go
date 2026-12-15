// environment_project_deleted_test.go — CreateEnvironment when the project is deleted under it (#5502).
package coretests

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/errclass"
)

// TestCreateEnvironment_ProjectDeletedAfterPreRead_IsNotFound pins the typed answer
// of CreateEnvironment's post-insert re-check. Unlike CreateFolder, CreateEnvironment
// pre-reads the project, so the project must go away AFTER that read: a gorm callback
// soft-deletes it right after the environment insert, on the insert's own transaction
// connection, which is the #2710 window (DeleteProject commits between the pre-read and
// the insert). LockLiveProject then reports not-live; that must be a typed not-found
// (404 over HTTP), not an untyped error the REST layer answers 500.
func TestCreateEnvironment_ProjectDeletedAfterPreRead_IsNotFound(t *testing.T) {
	t.Parallel()
	cs, db := freshFolderCoreDB(t)

	fired := false
	const cbName = "test:5502-delete-project-after-env-insert"
	require.NoError(t, db.Callback().Create().After("gorm:create").Register(cbName, func(tx *gorm.DB) {
		if fired || tx.Statement.Table != "environments" {
			return
		}
		fired = true
		_ = tx.Session(&gorm.Session{NewDB: true}).
			Exec("UPDATE projects SET deleted_at = ? WHERE id = ?", time.Now(), 1).Error
	}))
	t.Cleanup(func() { _ = db.Callback().Create().Remove(cbName) })

	env, err := cs.CreateEnvironment(context.Background(), 1, "orphan-env")
	require.True(t, fired, "premise: the project must be deleted after the pre-read, during the insert")
	require.Error(t, err)
	assert.Nil(t, env)
	assert.Equal(t, errclass.NotFound, errclass.Of(err), "got %v", err)
	assert.ErrorIs(t, err, storage.ErrProjectNotFound)

	// The insert rolled back with the failed check: no environment of that name.
	var n int64
	require.NoError(t, db.Unscoped().Model(&models.Environment{}).Where("name = ?", "orphan-env").Count(&n).Error)
	assert.Zero(t, n)
}
