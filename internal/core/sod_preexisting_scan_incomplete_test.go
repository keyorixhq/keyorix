package core

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CreateSoDPolicy commits the policy, then scans for principals that already hold
// both permissions. A scan that did not finish (a storage error, a principal it could
// not read, a panic) used to be dropped: no log, no audit row, and "no
// sod.pre_existing_violations event" read as "no pre-existing violations". These
// tests pin that the create still succeeds (the policy is committed) and that the
// unfinished scan leaves one Success=false sod.pre_existing_violations row telling the
// operator to repeat it, without the storage error text.

const sodScanFaultText = "sod-scan injected storage failure: row data must not reach the audit row"

func sodPreExistingRows(t *testing.T, st *store.LocalStorage) (complete, incomplete []models.AuditEvent) {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, st.DB().Where("event_type = ?", EventSoDPreExistingViolations).Order("id").Find(&rows).Error)
	for _, r := range rows {
		if r.Success == nil || *r.Success {
			complete = append(complete, r)
		} else {
			incomplete = append(incomplete, r)
		}
	}
	return complete, incomplete
}

// requireIncompleteScanRecorded asserts the create succeeded, the policy is stored,
// and exactly one unfinished-scan row was written in place of a "complete" one.
func requireIncompleteScanRecorded(t *testing.T, st *store.LocalStorage, policy *models.SoDPolicy, err error, wantFound int) {
	t.Helper()
	require.NoError(t, err, "the policy committed: a scan failure after the commit must not fail the create")
	require.NotNil(t, policy)
	stored, gerr := st.GetSoDPolicy(context.Background(), policy.ID)
	require.NoError(t, gerr)
	require.Equal(t, policy.Name, stored.Name)

	complete, incomplete := sodPreExistingRows(t, st)
	assert.Empty(t, complete, "an unfinished scan must not be reported as a finished one")
	require.Len(t, incomplete, 1, "an unfinished scan must leave exactly one Success=false %s row", EventSoDPreExistingViolations)
	desc := incomplete[0].Description
	assert.Contains(t, desc, fmt.Sprintf("new SoD policy %d", policy.ID))
	assert.Contains(t, desc, "did not finish")
	assert.Contains(t, desc, "run DetectSoDViolations to repeat the scan")
	assert.Contains(t, desc, fmt.Sprintf("(%d violation(s) found before it stopped)", wantFound))
	assert.NotContains(t, desc, "sod-scan injected", "the storage error text stays in the log")
	assert.NotContains(t, desc, "panic:", "a recovered panic value stays in the log")
	require.NotNil(t, incomplete[0].UserID, "the row names the actor")
}

func bootstrapAdminID(t *testing.T, st *store.LocalStorage) uint {
	t.Helper()
	admin, err := st.GetUserByUsername(context.Background(), "admin")
	require.NoError(t, err)
	return admin.ID
}

// nthCallFault fails (or panics on) calls from..to of one storage method, counting
// every call. Call #1 of the role reads is the actor's own admin check in
// CreateSoDPolicy, before the transaction; later calls belong to the scan.
type nthCallFault struct {
	calls    atomic.Int32
	from, to int32
	panics   bool
}

func (f *nthCallFault) hit() error {
	n := f.calls.Add(1)
	if n < f.from || (f.to > 0 && n > f.to) {
		return nil
	}
	if f.panics {
		panic(sodScanFaultText)
	}
	return errors.New(sodScanFaultText)
}

func TestCreateSoDPolicy_UserScanError_RecordedAsIncomplete(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	adminID := bootstrapAdminID(t, st)
	f := &nthCallFault{from: 2, to: 2}
	c.storage = hooked(c.storage, &storeHooks{
		GetUserGroupRoleIDsAt: func(next corestorage.Storage, ctx context.Context, userID uint, scope corestorage.Scope) ([]uint, error) {
			if err := f.hit(); err != nil {
				return nil, err
			}
			return next.GetUserGroupRoleIDsAt(ctx, userID, scope)
		},
	})

	policy, err := c.CreateSoDPolicy(context.Background(), adminID, "scan-user-fault", "", "secrets.read", "secrets.write")
	require.GreaterOrEqual(t, f.calls.Load(), int32(2), "the fault must have reached the scan")
	requireIncompleteScanRecorded(t, st, policy, err, 0)
}

func TestCreateSoDPolicy_MachineScanError_RecordedAsIncomplete(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	ctx := context.Background()
	adminID := bootstrapAdminID(t, st)
	m, err := c.CreateMachineIdentity(ctx, 1, "sod-scan-svc", MachineTypeService, "", "", 0, 0)
	require.NoError(t, err)
	role, err := st.GetRoleByName(ctx, "project_agent")
	require.NoError(t, err)
	require.NoError(t, st.AssignMachineRole(ctx, m.ID, role.ID, corestorage.Scope{ProjectID: 1}))

	var machineReads atomic.Int32
	c.storage = hooked(c.storage, &storeHooks{
		RoleSetHasPermission: func(next corestorage.Storage, ctx context.Context, roleIDs []uint, permission string) (bool, error) {
			machineReads.Add(1)
			return false, errors.New(sodScanFaultText)
		},
	})

	policy, err := c.CreateSoDPolicy(ctx, adminID, "scan-machine-fault", "", "secrets.read", "secrets.write")
	require.Positive(t, machineReads.Load(), "the fault must have reached the machine scan")
	// The bootstrap admin holds every permission via the admin role: one violation
	// found among the users before the machine scan failed.
	requireIncompleteScanRecorded(t, st, policy, err, 1)
}

func TestCreateSoDPolicy_LaterUserPageError_RecordedAsIncomplete(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	adminID := bootstrapAdminID(t, st)
	var pages atomic.Int32
	c.storage = hooked(c.storage, &storeHooks{
		ListUsers: func(next corestorage.Storage, ctx context.Context, filter *corestorage.UserFilter) ([]*models.User, int64, error) {
			pages.Add(1)
			if filter.Page >= 2 {
				return nil, 0, errors.New(sodScanFaultText)
			}
			users, _, err := next.ListUsers(ctx, filter)
			if err != nil {
				return nil, 0, err
			}
			// Pad page 1 to a full page with inactive users (skipped without a read)
			// and report more in total, so the scan asks for page 2.
			for i := len(users); i < filter.PageSize; i++ {
				users = append(users, &models.User{ID: uint(100000 + i), IsActive: false})
			}
			return users, int64(filter.PageSize + 1), nil
		},
	})

	policy, err := c.CreateSoDPolicy(context.Background(), adminID, "scan-page-fault", "", "secrets.read", "secrets.write")
	require.Equal(t, int32(2), pages.Load(), "the scan must have asked for page 2")
	// The admin on page 1 is a violation found before page 2 failed.
	requireIncompleteScanRecorded(t, st, policy, err, 1)
}

func TestCreateSoDPolicy_ScanPanic_PolicyStaysCreated(t *testing.T) {
	t.Parallel()
	c, st := newBootstrappedCore(t)
	adminID := bootstrapAdminID(t, st)
	f := &nthCallFault{from: 2, to: 2, panics: true}
	c.storage = hooked(c.storage, &storeHooks{
		GetUserGroupRoleIDsAt: func(next corestorage.Storage, ctx context.Context, userID uint, scope corestorage.Scope) ([]uint, error) {
			if err := f.hit(); err != nil {
				return nil, err
			}
			return next.GetUserGroupRoleIDsAt(ctx, userID, scope)
		},
	})

	var policy *models.SoDPolicy
	var err error
	require.NotPanics(t, func() {
		policy, err = c.CreateSoDPolicy(context.Background(), adminID, "scan-recovered", "", "secrets.read", "secrets.write")
	}, "a panic in the scan after the commit must not escape as a failed create")
	requireIncompleteScanRecorded(t, st, policy, err, 0)
}

// The scan's reads are not the authorization decision: the actor's own admin check
// (call #1 of each role read, before the transaction) fails closed on a storage
// error, with no policy, no created row and no scan row.
func TestCreateSoDPolicy_ActorAdminCheckFault_FailsClosed(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"GetUserRoleIDsAt", "GetUserGroupRoleIDsAt"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			c, st := newBootstrappedCore(t)
			adminID := bootstrapAdminID(t, st)
			f := &nthCallFault{from: 1, to: 1}
			read := func(next corestorage.Storage, ctx context.Context, userID uint, scope corestorage.Scope, call func() ([]uint, error)) ([]uint, error) {
				if err := f.hit(); err != nil {
					return nil, err
				}
				return call()
			}
			hooks := &storeHooks{}
			if method == "GetUserRoleIDsAt" {
				hooks.GetUserRoleIDsAt = func(next corestorage.Storage, ctx context.Context, userID uint, scope corestorage.Scope) ([]uint, error) {
					return read(next, ctx, userID, scope, func() ([]uint, error) { return next.GetUserRoleIDsAt(ctx, userID, scope) })
				}
			} else {
				hooks.GetUserGroupRoleIDsAt = func(next corestorage.Storage, ctx context.Context, userID uint, scope corestorage.Scope) ([]uint, error) {
					return read(next, ctx, userID, scope, func() ([]uint, error) { return next.GetUserGroupRoleIDsAt(ctx, userID, scope) })
				}
			}
			c.storage = hooked(c.storage, hooks)

			policy, err := c.CreateSoDPolicy(context.Background(), adminID, "actor-check-fault", "", "secrets.read", "secrets.write")
			require.Error(t, err, "a fault on the actor's own admin check must refuse the create")
			assert.Nil(t, policy)
			policies, lerr := st.ListSoDPolicies(context.Background())
			require.NoError(t, lerr)
			assert.Empty(t, policies, "no policy may be stored")
			var created int64
			require.NoError(t, st.DB().Model(&models.AuditEvent{}).
				Where("event_type = ? AND success = ?", EventSoDPolicyCreated, true).Count(&created).Error)
			assert.Zero(t, created)
			complete, incomplete := sodPreExistingRows(t, st)
			assert.Empty(t, complete)
			assert.Empty(t, incomplete, "no scan runs when the create was refused")
		})
	}
}
