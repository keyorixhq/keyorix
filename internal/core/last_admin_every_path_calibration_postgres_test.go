package core

// last_admin_every_path_calibration_postgres_test.go — SCIM-LASTADMIN-PG-1: the
// red half of TestLastAdmin_EveryRemovalPath_CrossReplicaPostgres. The same
// race, on replicas whose storage has the last-admin serialization taken out,
// must report a violation for every path; otherwise the sweep could be green
// because its harness never put the two replicas inside the window.

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// lastAdminCalibrationIterations: without serialization both replicas reach
// their write on every iteration (nothing holds the second back), so two are
// enough to see it.
const lastAdminCalibrationIterations = 2

// unserializedLastAdminStore is the mutant: lastAdminGuardLockKey is granted
// without taking the advisory lock (as after a lost lock), and the grant-row
// read of the in-transaction fence takes no row lock (same rows, read through
// ListProjectRoleAssignments). WrapTx carries both into the write transaction.
func unserializedLastAdminStore(inner storage.Storage) storage.Storage {
	return storagetest.Hooked(inner, &storagetest.StoreHooks{
		WrapTx: true,
		WithNamedLock: func(next storage.Storage, ctx context.Context, key string, fn func(context.Context) error) error {
			if key == lastAdminGuardLockKey {
				return fn(ctx)
			}
			return next.WithNamedLock(ctx, key, fn)
		},
		ListGlobalAdminAssignmentsForUpdate: func(next storage.Storage, ctx context.Context, adminRoleIDs []uint) ([]storage.RoleAssignment, error) {
			all, err := next.ListProjectRoleAssignments(ctx, 0)
			if err != nil {
				return nil, err
			}
			return slices.DeleteFunc(all, func(a storage.RoleAssignment) bool {
				return a.ProjectID != 0 || a.EnvironmentID != 0 || !slices.Contains(adminRoleIDs, a.RoleID)
			}), nil
		},
	})
}

// lastAdminSerializedInStorage are the paths whose removal is one storage
// call, RemoveGlobalAdminRoleGuarded, that row-locks the grants and their
// holders and re-checks inside itself (local_rbac.go). The mutant above cannot
// reach inside it (StoreHooks has no hook for it), so these paths must STILL
// keep the invariant under the mutant: that is the claim their row is
// checked for. A red proof for them needs a storage-level mutant.
var lastAdminSerializedInStorage = []string{"RemoveUserRole", "SetUserRoles"}

// TestLastAdmin_EveryRemovalPath_Calibration_Postgres runs the sweep's race on
// unserializedLastAdminStore replicas: every path not in
// lastAdminSerializedInStorage must break the invariant (observed: both
// replicas past the check, no admin left), and those in it must not.
func TestLastAdmin_EveryRemovalPath_Calibration_Postgres(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())
	base := pgTestDSN(t)
	for _, p := range lastAdminPGPaths() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			for iter := range lastAdminCalibrationIterations {
				o := runLastAdminPathRace(t, base, p, iter, unserializedLastAdminStore)
				v := o.violations(p)
				t.Logf("iteration %d: bothPastCheck=%v live=%d errA=%v errB=%v", iter, o.bothPastCheck, o.live, o.errA, o.errB)
				if slices.Contains(lastAdminSerializedInStorage, p.name) {
					require.Emptyf(t, v, "iteration %d: %s is listed as serialized inside RemoveGlobalAdminRoleGuarded, "+
						"which the mutant does not touch, yet it broke the invariant", iter, p.name)
					continue
				}
				require.NotEmptyf(t, v, "iteration %d: %s kept the invariant with the last-admin serialization removed, "+
					"so the sweep's race cannot tell a working guard from a missing one", iter, p.name)
				require.Truef(t, o.bothPastCheck, "iteration %d: %s broke the invariant without both replicas inside the window: %v",
					iter, p.name, v)
			}
		})
	}
}
