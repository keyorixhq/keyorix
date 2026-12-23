// project_update_description_race_test.go — #5892.
//
// PUT /api/v1/projects/{id} without a description used to read the stored one
// (handler) and write it back in a later transaction (core), so a description
// edit that landed in between was lost. core.UpdateProject now takes the
// description as *string and UpdateProjectFields leaves the column out of the SET
// list when it is nil: the merge is one statement.
//
// The interleaving: replica B edits the description in the window right after A
// starts its rename (A's first read of the project row). Two independent
// connection pools, so B's write really is another session. A hook that never
// fires would make the test vacuous, so each test asserts it fired.
package core

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// afterAProjectRead runs concurrent once, right after replica A's first SELECT
// on the projects table returned, so what A read is stale from then on.
func (f *ctaReview) afterAProjectRead(concurrent func()) (fired func() bool) {
	f.t.Helper()
	var once sync.Once
	hit := false
	require.NoError(f.t, f.dbA.Callback().Query().After("gorm:query").Register("desc-race:after-project-read", func(tx *gorm.DB) {
		if tx.Statement.Table != "projects" {
			return
		}
		once.Do(func() {
			hit = true
			concurrent()
		})
	}))
	return func() bool { return hit }
}

func runProjectUpdateDescriptionRace(t *testing.T, f *ctaReview) {
	t.Helper()
	proj, err := f.setup.CreateProject(f.ctx, "proj-5892", "original")
	require.NoError(t, err)

	t.Run("rename without description keeps a concurrent description edit", func(t *testing.T) {
		var editErr error
		fired := f.afterAProjectRead(func() {
			edited := "edited by B"
			_, editErr = f.coreB.UpdateProject(f.ctx, proj.ID, "proj-5892", &edited, nil)
		})

		got, err := f.coreA.UpdateProject(WithMutationAuditActor(f.ctx, f.adminID), proj.ID, "proj-5892-renamed", nil, nil)
		require.NoError(t, err)
		require.True(t, fired(), "replica A never read the project row: the interleaving under test never happened")
		require.NoError(t, editErr, "replica B's description edit must report success")

		var persisted models.Project
		require.NoError(t, f.setupDB.First(&persisted, proj.ID).Error)
		assert.Equal(t, "proj-5892-renamed", persisted.Name)
		assert.Equal(t, "edited by B", persisted.Description, "the omitted description must not be written back from an earlier read")
		assert.Equal(t, "edited by B", got.Description, "the response shows the stored description, not an empty or stale one")

		var rows int64
		require.NoError(t, f.setupDB.Model(&models.AuditEvent{}).
			Where("event_type = ? AND project_id = ?", EventProjectUpdated, proj.ID).Count(&rows).Error)
		assert.Equal(t, int64(1), rows, "the rename writes its project.updated row")
	})

	t.Run("an explicit empty description still clears it", func(t *testing.T) {
		empty := ""
		got, err := f.coreA.UpdateProject(f.ctx, proj.ID, "proj-5892-renamed", &empty, nil)
		require.NoError(t, err)
		assert.Equal(t, "", got.Description)

		var persisted models.Project
		require.NoError(t, f.setupDB.First(&persisted, proj.ID).Error)
		assert.Equal(t, "", persisted.Description)
	})
}

func TestProjectUpdateDescriptionRace_SQLite(t *testing.T) {
	t.Parallel()
	runProjectUpdateDescriptionRace(t, newCTAReviewSQLite(t))
}

func TestProjectUpdateDescriptionRace_Postgres(t *testing.T) {
	t.Parallel()
	runProjectUpdateDescriptionRace(t, newCTAReview(t))
}
