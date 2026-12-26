package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// projectPurgeChildModels are the child tables purgeProjectChildren deletes from
// (the leases and configs are also read by projectHasNoLiveLease). A fixture that
// purges projects must migrate them, as production does.
func projectPurgeChildModels() []any {
	out := []any{&models.DynamicSecretConfig{}, &models.DynamicSecretLease{}, &models.ProjectInvitation{},
		&models.SetupToken{}, &models.ProjectMembership{}}
	for _, c := range ProjectPurgeIndirectCascades() {
		out = append(out, c.Model)
	}
	for _, c := range ProjectPurgeCascades() {
		out = append(out, c.Model)
	}
	for _, n := range ProjectPurgeNullifies() {
		out = append(out, n.Model)
	}
	return out
}

// projectPurgeModels are the tables PurgeDeletedProjectsBefore reads or deletes from.
func projectPurgeModels() []any {
	return append([]any{&models.Project{}, &models.Environment{}, &models.UserRole{}, &models.GroupRole{}, &models.MachineIdentityRole{}},
		projectPurgeChildModels()...)
}

// projectChildren are the ids of one project's child rows, one of each kind.
type projectChildren struct {
	config, lease, invitation, setupToken, membership uint
}

// seedProjectChildren gives project p a dynamic-secret config with one lease in
// leaseStatus, an invitation with its accept token, and a membership.
func seedProjectChildren(t *testing.T, db *gorm.DB, p uint, leaseStatus string) projectChildren {
	t.Helper()
	var c projectChildren
	c.config = seedRowReferencing(t, db, &models.DynamicSecretConfig{}, "project_id", p)
	c.lease = seedRowReferencing(t, db, &models.DynamicSecretLease{}, "config_id", c.config)
	require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("id = ?", c.lease).
		Updates(map[string]any{"project_id": p, "status": leaseStatus}).Error)
	c.invitation = seedRowReferencing(t, db, &models.ProjectInvitation{}, "project_id", p)
	c.setupToken = seedRowReferencing(t, db, &models.SetupToken{}, "subject_user_id", c.invitation) // unique token values
	require.NoError(t, db.Model(&models.SetupToken{}).Where("id = ?", c.setupToken).
		Update("invitation_id", c.invitation).Error)
	c.membership = seedRowReferencing(t, db, &models.ProjectMembership{}, "project_id", p)
	return c
}

func countProjectChildren(t *testing.T, db *gorm.DB, c projectChildren) map[string]int64 {
	t.Helper()
	return map[string]int64{
		"dynamic_secret_configs": countPurgeRefRows(t, db, "dynamic_secret_configs", "id = ?", c.config),
		"dynamic_secret_leases":  countPurgeRefRows(t, db, "dynamic_secret_leases", "id = ?", c.lease),
		"project_invitations":    countPurgeRefRows(t, db, "project_invitations", "id = ?", c.invitation),
		"setup_tokens":           countPurgeRefRows(t, db, "setup_tokens", "id = ?", c.setupToken),
		"project_memberships":    countPurgeRefRows(t, db, "project_memberships", "id = ?", c.membership),
	}
}

func allProjectChildren(n int64) map[string]int64 {
	return map[string]int64{"dynamic_secret_configs": n, "dynamic_secret_leases": n,
		"project_invitations": n, "setup_tokens": n, "project_memberships": n}
}

func softDeleteProjectAt(t *testing.T, db *gorm.DB, id uint, at time.Time) {
	t.Helper()
	require.NoError(t, db.Model(&models.Project{}).Where("id = ?", id).Update("deleted_at", at).Error)
}

// TestPurgeDeletedProjectsBefore_RemovesProjectChildren (F7, FABLE-INFOSEC-DATA-1):
// a purged project's dynamic-secret configs (with the encrypted admin DSN), their
// finished leases (with the encrypted issued credential), its invitations with
// their accept tokens, and its memberships go with it; a live project's rows stay.
// Runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
func TestPurgeDeletedProjectsBefore_RemovesProjectChildren(t *testing.T) {
	for _, be := range purgeBackends(t, projectPurgeModels()...) {
		t.Run(be.name, func(t *testing.T) {
			db := be.db
			ctx := context.Background()
			gone := &models.Project{Name: "gone"}
			live := &models.Project{Name: "live"}
			require.NoError(t, db.Create(gone).Error)
			require.NoError(t, db.Create(live).Error)
			goneRevoked := seedProjectChildren(t, db, gone.ID, "revoked")
			goneExpired := seedProjectChildren(t, db, gone.ID, "expired")
			liveKids := seedProjectChildren(t, db, live.ID, "revoked")
			softDeleteProjectAt(t, db, gone.ID, time.Now().UTC().AddDate(0, 0, -40))

			n, err := NewLocalStorage(db).PurgeDeletedProjectsBefore(ctx, time.Now().UTC().AddDate(0, 0, -30))
			require.NoError(t, err)
			require.EqualValues(t, 1, n)

			require.Equal(t, allProjectChildren(0), countProjectChildren(t, db, goneRevoked), "purged project, revoked lease")
			require.Equal(t, allProjectChildren(0), countProjectChildren(t, db, goneExpired), "purged project, expired lease")
			require.Equal(t, allProjectChildren(1), countProjectChildren(t, db, liveKids), "a live project's rows must stay")
		})
	}
}

// TestPurgeDeletedProjectsBefore_HoldsProjectWithLiveLease: a lease that may still
// hold a real credential on the target database (active, or revoke_failed and due
// a retry) is revoked by the sweep through its config's admin DSN. Deleting the
// config would leave a database role nothing can drop, so the project, its config
// and the lease stay until the lease is finished; the next purge then removes them.
// The lease is matched by project_id and, separately, by config_id alone.
func TestPurgeDeletedProjectsBefore_HoldsProjectWithLiveLease(t *testing.T) {
	for _, be := range purgeBackends(t, projectPurgeModels()...) {
		for _, tc := range []struct {
			name, status string
			byConfigOnly bool
		}{
			{"active", "active", false},
			{"revoke_failed", "revoke_failed", false},
			{"active_by_config_only", "active", true},
		} {
			t.Run(be.name+"/"+tc.name, func(t *testing.T) {
				db := be.db
				ctx := context.Background()
				p := &models.Project{Name: "held-" + tc.name}
				require.NoError(t, db.Create(p).Error)
				kids := seedProjectChildren(t, db, p.ID, tc.status)
				if tc.byConfigOnly {
					require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("id = ?", kids.lease).
						Update("project_id", 0).Error)
				}
				softDeleteProjectAt(t, db, p.ID, time.Now().UTC().AddDate(0, 0, -40))
				cutoff := time.Now().UTC().AddDate(0, 0, -30)
				ls := NewLocalStorage(db)

				n, err := ls.PurgeDeletedProjectsBefore(ctx, cutoff)
				require.NoError(t, err)
				require.Zero(t, n)
				require.EqualValues(t, 1, countPurgeRefRows(t, db, "projects", "id = ?", p.ID), "project with a live lease is held")
				require.Equal(t, allProjectChildren(1), countProjectChildren(t, db, kids), "its rows are held with it")

				require.NoError(t, db.Model(&models.DynamicSecretLease{}).Where("id = ?", kids.lease).
					Update("status", "revoked").Error)
				n, err = ls.PurgeDeletedProjectsBefore(ctx, cutoff)
				require.NoError(t, err)
				require.EqualValues(t, 1, n)
				require.Equal(t, allProjectChildren(0), countProjectChildren(t, db, kids), "purged once the lease is finished")
			})
		}
	}
}
