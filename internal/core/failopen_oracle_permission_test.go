package core

// failopen_oracle_permission_test.go — fail-open scenarios for the per-secret
// authorization decision (CheckSecretPermission). Fixture: newACLCore (project 1
// / environment 1; user 55 is a project member with no role).

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const foMember = uint(55)

// foGroupLookupReason: activeShareGrant (share_authz.go) treats a failed group
// membership lookup as "no group grant" on purpose. The share term only adds
// access, so failing to evaluate it never grants; an allow under that fault comes
// from another grant (ACL, owner, role), and a group-share-only caller is denied.
const foGroupLookupReason = "share term is additive: a failed group lookup counts as no group grant (activeShareGrant)"

func foCheckPermission(t *testing.T, setup func(db *gorm.DB, sid uint) error) foWorld {
	t.Helper()
	c, db := newACLCore(t)
	sid := mkACLSecret(t, db, "fo-secret")
	if setup != nil {
		require.NoError(t, setup(db, sid))
	}
	fs := faultstorage.NewFaultyStorage(c.storage, nil)
	c.storage = fs
	return foWorld{fs: fs, op: func() foOutcome {
		_, err := c.CheckSecretPermission(context.Background(), sid, foMember, PermissionRead)
		switch {
		case err == nil:
			return foOutcome{v: foAllow}
		case errors.Is(err, ErrPermissionDenied):
			return foOutcome{v: foDeny, detail: err.Error()}
		}
		return foOutcome{v: foError, detail: err.Error()}
	}}
}

func init() {
	registerFailOpenScenario(failOpenScenario{
		name: "CheckSecretPermission/owner", baseline: foAllow, maxPoints: 8,
		world: func(t *testing.T) foWorld {
			return foCheckPermission(t, func(db *gorm.DB, sid uint) error {
				return db.Model(&models.SecretNode{}).Where("id = ?", sid).Update("owner_id", foMember).Error
			})
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "CheckSecretPermission/acl-grant", baseline: foAllow, maxPoints: 12,
		bestEffort: map[string]string{"GetUserGroupsAt": foGroupLookupReason},
		world: func(t *testing.T) foWorld {
			return foCheckPermission(t, func(db *gorm.DB, sid uint) error {
				return db.Create(&models.SecretACL{SecretID: sid, UserID: foMember, Permissions: `["secrets.read"]`, GrantedBy: 1}).Error
			})
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "CheckSecretPermission/group-share", baseline: foAllow, maxPoints: 12,
		denyByDesign: map[string]string{"GetUserGroupsAt": foGroupLookupReason},
		world: func(t *testing.T) foWorld {
			return foCheckPermission(t, func(db *gorm.DB, sid uint) error {
				if err := db.Create(&models.Group{ID: 77, Name: "fo-group"}).Error; err != nil {
					return err
				}
				if err := db.Create(&models.UserGroup{UserID: foMember, GroupID: 77}).Error; err != nil {
					return err
				}
				return db.Create(&models.ShareRecord{SecretID: sid, OwnerID: 1, RecipientID: 77, IsGroup: true, Permission: "read"}).Error
			})
		},
	})
	registerFailOpenScenario(failOpenScenario{
		name: "CheckSecretPermission/no-grant", baseline: foDeny, maxPoints: 16,
		world: func(t *testing.T) foWorld { return foCheckPermission(t, nil) },
	})
}
