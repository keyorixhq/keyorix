// authorize_lookup_outage_class_test.go — #5978: the authorization lookups outside
// the per-secret ACL walk (role resolution for users and machines, role-scope
// discovery, the share term's share list and membership, the live-owner membership)
// answer an outage when they fault, whatever the fault's shape. The fault here is a
// scan error: nothing IsAuthorizeTransient recognises as a lost connection, so before
// the fix each of these reads answered 403 / PermissionDenied ("no permission")
// instead of 503 / Unavailable. Access stays refused, the error text names nothing of
// the cause, and a positive not-found keeps its non-outage denial.
package core

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// errAuthzLookupScan is the shape database/sql gives a row it cannot decode: not a
// net.Error, no driver or pgconn type, no connection errno.
var errAuthzLookupScan = errors.New(`sql: Scan error on column index 1, name "role_id": converting NULL to uint is unsupported`)

// lastCallOf returns the 1-based call number of method's last call in calls, or 0.
func lastCallOf(calls []faultstorage.CallRecord, method string) int {
	n, last := 0, 0
	for _, rec := range calls {
		if rec.Method == method {
			n++
			last = n
		}
	}
	return last
}

func TestAuthorizeLookupScanFault_IsOutageClass(t *testing.T) {
	ctx := context.Background()
	c, db := newACLCore(t)
	sid := mkACLSecret(t, db, "authz-lookup-secret")
	// User 42 (a project member, no permission-bearing role) holds a read share, so
	// AuthorizeSecret reaches the share term and then its membership check. User 7
	// owns the secret, so CheckSecretPermission reads the live-owner membership.
	require.NoError(t, db.Create(&models.ShareRecord{SecretID: sid, OwnerID: 7, RecipientID: 42, Permission: "read"}).Error)
	require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", sid).Update("owner_id", 7).Error)
	scope := Scope{ProjectID: 1, EnvironmentID: 1}

	type decision func(*KeyorixCore) (bool, error)
	cases := []struct {
		name, method string
		call         decision
		unfaulted    bool // the answer without a fault: the fault must turn it into an outage, never a grant
	}{
		{"Authorize", "ResolveUserPermissionAt", func(k *KeyorixCore) (bool, error) {
			return k.Authorize(ctx, 55, "secrets.read", scope)
		}, false},
		{"AuthorizeSecret/role", "ResolveUserPermissionAt", func(k *KeyorixCore) (bool, error) {
			return k.AuthorizeSecret(ctx, 42, sid, "secrets.read")
		}, true},
		{"AuthorizePrincipal/machine", "ResolveMachinePermissionAt", func(k *KeyorixCore) (bool, error) {
			return k.AuthorizePrincipal(ctx, ActorTypeMachine, 9, "secrets.read", scope)
		}, false},
		{"AuthorizeSecret/share", "ListSharesBySecret", func(k *KeyorixCore) (bool, error) {
			return k.AuthorizeSecret(ctx, 42, sid, "secrets.read")
		}, true},
		{"AuthorizeSecret/share-membership", "IsProjectMember", func(k *KeyorixCore) (bool, error) {
			return k.AuthorizeSecret(ctx, 42, sid, "secrets.read")
		}, true},
		{"CheckSecretPermission/live-owner", "IsProjectMember", func(k *KeyorixCore) (bool, error) {
			pc, err := k.CheckSecretPermission(ctx, sid, 7, PermissionRead)
			return pc != nil, err
		}, true},
		{"HoldsPermissionInAnyScope/user", "GetUserRoleScopes", func(k *KeyorixCore) (bool, error) {
			return k.HoldsPermissionInAnyScope(ctx, ActorTypeUser, 55, "secrets.read")
		}, false},
		{"HoldsPermissionInAnyScope/machine", "GetMachineRoleScopes", func(k *KeyorixCore) (bool, error) {
			return k.HoldsPermissionInAnyScope(ctx, ActorTypeMachine, 9, "secrets.read")
		}, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/%s", tc.name, tc.method), func(t *testing.T) {
			probe := faultstorage.NewFaultyStorage(c.storage, nil)
			ok, err := tc.call(newACLCoreWithStorage(c, probe))
			require.NoError(t, err, "unfaulted")
			require.Equal(t, tc.unfaulted, ok, "precondition: unfaulted answer")
			nth := lastCallOf(probe.Calls(), tc.method)
			require.NotZero(t, nth, "%s is not read by this decision: the case proves nothing", tc.method)

			faulty := faultstorage.NewFaultyStorage(c.storage, &faultstorage.FaultSpec{
				Method: tc.method, NthCall: nth, Kind: faultstorage.KindError, Err: errAuthzLookupScan,
			})
			ok, err = tc.call(newACLCoreWithStorage(c, faulty))
			require.True(t, faulty.Fired(), "the %s#%d fault must fire, or this case proves nothing", tc.method, nth)
			require.Error(t, err)
			assert.False(t, ok, "an outage must never grant")
			assert.True(t, IsAuthorizeTransient(ctx, err), "a scan fault on %s must answer 503 / Unavailable, not 403", tc.method)
			assert.True(t, IsStorageReadUnavailable(err))
			assert.ErrorIs(t, err, errAuthzLookupScan, "the cause stays reachable for the server log")
			assert.NotContains(t, err.Error(), "role_id", "the text must repeat nothing of the cause")
		})
	}

	// A positive not-found is a verdict on the row, not an outage: it still denies,
	// and IsAuthorizeTransient leaves it a denial.
	t.Run("positive-not-found/ListSharesBySecret", func(t *testing.T) {
		faulty := faultstorage.NewFaultyStorage(c.storage, &faultstorage.FaultSpec{
			Method: "ListSharesBySecret", NthCall: 1, Kind: faultstorage.KindError, Err: fmt.Errorf("share not found: %w", gorm.ErrRecordNotFound),
		})
		ok, err := newACLCoreWithStorage(c, faulty).AuthorizeSecret(ctx, 42, sid, "secrets.read")
		require.True(t, faulty.Fired())
		require.Error(t, err)
		assert.False(t, ok)
		assert.False(t, IsAuthorizeTransient(ctx, err), "a positive not-found must stay a denial, not an outage")
	})
}
