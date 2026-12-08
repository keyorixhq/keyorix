package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A secret GET allows through a share to the user's group must be in the user's list.
// ListSharesByUser is direct-only (is_group = false), so tier 3 of ListReadableSecrets
// and ListSecretsWithSharingInfo used to miss every group-shared secret. For each case the
// list and GET must agree, so the test also pins the safety direction: a group share GET
// refuses (expired, deleted group, membership scoped to another project, unknown level,
// user not in the project) must not be listed.
func TestListReadableSecrets_GroupShareMatchesGet(t *testing.T) {
	w := newC4World(t, "sqlite")
	ctx := context.Background()
	owner := w.user()
	p := w.project()
	pOther := w.project()
	e := w.env(p.ID)
	empty := w.role(false) // membership only, no permission: the user has no role scope, so tier 3
	member := func(u *models.User) {
		require.NoError(t, w.db.Create(&models.UserRole{UserID: u.ID, RoleID: empty.ID, ProjectID: p.ID}).Error)
	}
	member(owner)
	past := time.Now().Add(-time.Hour)

	cases := []struct {
		name  string
		setup func(alice *models.User, sec *models.SecretNode)
		want  bool // listed (and gettable)
	}{
		{"direct share (control)", func(a *models.User, s *models.SecretNode) {
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: a.ID, Permission: "read"}).Error)
		}, true},
		{"group read", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)
		}, true},
		{"group write", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "write"}).Error)
		}, true},
		{"group membership scoped to the secret's project", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID, ProjectID: p.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)
		}, true},
		{"group membership scoped to another project", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID, ProjectID: pOther.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)
		}, false},
		{"group share expired", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read", ExpiresAt: &past}).Error)
		}, false},
		{"group deleted", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)
			require.NoError(t, w.db.Delete(&models.Group{}, g.ID).Error)
		}, false},
		{"group share revoked", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)
			require.NoError(t, w.db.Where("secret_id = ?", s.ID).Delete(&models.ShareRecord{}).Error)
		}, false},
		{"group share with an unknown level", func(a *models.User, s *models.SecretNode) {
			g := w.group()
			require.NoError(t, w.db.Create(&models.UserGroup{UserID: a.ID, GroupID: g.ID}).Error)
			require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: s.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "owner"}).Error)
		}, false},
		{"group of a user who is not a project member", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alice := w.user()
			if tc.setup != nil {
				member(alice)
			}
			sec := &models.SecretNode{Name: "s-" + tc.name, ProjectID: p.ID, EnvironmentID: e.ID, IsSecret: true, Type: "generic",
				Status: "active", OwnerID: owner.ID, CreatedAt: time.Now(), UpdatedAt: time.Now()}
			require.NoError(t, w.db.Create(sec).Error)
			if tc.setup != nil {
				tc.setup(alice, sec)
			} else {
				g := w.group()
				require.NoError(t, w.db.Create(&models.UserGroup{UserID: alice.ID, GroupID: g.ID}).Error)
				require.NoError(t, w.db.Create(&models.ShareRecord{SecretID: sec.ID, OwnerID: owner.ID, RecipientID: g.ID, IsGroup: true, Permission: "read"}).Error)
			}
			resp, err := w.core.ListReadableSecrets(ctx, alice.ID, alice.ID, &models.SecretListFilter{Page: 1, PageSize: 100})
			require.NoError(t, err)
			listed := false
			for _, s := range resp.Secrets {
				listed = listed || s.ID == sec.ID
			}
			_, gerr := w.core.GetSecretWithPermissionCheck(ctx, sec.ID, alice.ID)
			require.Equal(t, tc.want, gerr == nil, "GET (get_err=%v)", gerr)
			require.Equal(t, tc.want, listed, "listed")
		})
	}
}
