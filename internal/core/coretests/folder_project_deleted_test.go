// folder_project_deleted_test.go — CreateFolder when the project is deleted under it (#5502).
package coretests

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/errclass"
)

// TestCreateFolder_ProjectDeletedBeforeLiveCheck_IsNotFound pins the typed
// answer of CreateFolder's write-then-check: CreateFolder has no project
// pre-read, so soft-deleting the project makes LockLiveProject report not-live
// after the insert. That must be a typed not-found (404 over HTTP), not an
// untyped error the REST layer answers 500 (nightly strict OpenAPI fuzz #5502).
func TestCreateFolder_ProjectDeletedBeforeLiveCheck_IsNotFound(t *testing.T) {
	t.Parallel()
	cs, db := freshFolderCoreDB(t)
	require.NoError(t, db.Delete(&models.Project{}, 1).Error)

	folder, err := cs.CreateFolder(context.Background(), 1, "orphan", 1, 5, nil)
	require.Error(t, err)
	assert.Nil(t, folder)
	assert.Equal(t, errclass.NotFound, errclass.Of(err), "got %v", err)
	assert.ErrorIs(t, err, storage.ErrProjectNotFound)

	// The insert rolled back with the failed check: no folder under the deleted project.
	var n int64
	require.NoError(t, db.Model(&models.SecretNode{}).Where("project_id = ?", 1).Count(&n).Error)
	assert.Zero(t, n)
}
