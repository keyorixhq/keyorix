package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

var scimLastAdminModels = []any{
	&models.User{}, &models.Role{}, &models.Permission{}, &models.RolePermission{},
	&models.UserRole{}, &models.Group{}, &models.UserGroup{}, &models.GroupRole{},
	&models.Project{}, &models.Environment{}, &models.SystemMetadata{},
	&models.SoDPolicy{}, &models.AuditEvent{}, &models.PendingAuditEvent{},
}

// TestConcurrency_UpdateSCIMUser_CrossReplicaPostgres_LastAdminGuard is GUARD-2's
// regression test for the inventory's Item B: UpdateSCIMUser's last-admin guard
// (guardLastAdminDeactivation + the deactivating write) was serialized ONLY by
// accountStateMu, an in-process mutex, which is cross-replica-unsafe. Two
// replicas deactivate (active=false) the install's only two global admins at
// the same time; see raceSCIMLastAdminCrossReplica for the forced interleaving.
//
// SCIM-LASTADMIN-TAILS-1: this test used to migrate scimLastAdminModels, which
// lacks the personal_access_tokens and sessions tables the deactivating
// transaction writes, so both deactivations failed with a storage error and
// "at least one admin is active" held without any race. It now shares the
// DeprovisionSCIMUser test's fixture and requires one success and one refusal.
func TestConcurrency_UpdateSCIMUser_CrossReplicaPostgres_LastAdminGuard(t *testing.T) {
	t.Parallel()
	inactive := false
	raceSCIMLastAdminCrossReplica(t, "UpdateSCIMUser", func(ctx context.Context, c *KeyorixCore, id uint) error {
		_, err := c.UpdateSCIMUser(ctx, 0, id, nil, nil, &inactive)
		return err
	})
}
