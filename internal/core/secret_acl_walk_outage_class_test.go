// secret_acl_walk_outage_class_test.go — #5972: every read of the per-secret ACL
// walk, not only the grant row (#5788), answers an outage when it faults, whatever
// the fault's shape. The fault here is a scan error: nothing IsAuthorizeTransient
// recognises as a lost connection, so before the fix the ancestor chain, the grant
// node and the grantee's membership reads answered 403 / PermissionDenied ("no
// grant") instead of 503 / Unavailable. Access stays refused, the error text names
// nothing of the cause, and a positive not-found keeps its non-outage denial.
package core

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/keyorixhq/keyorix/internal/faultstorage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// errACLWalkScan is the shape database/sql gives a row it cannot decode: not a
// net.Error, no driver or pgconn type, no connection errno.
var errACLWalkScan = errors.New(`sql: Scan error on column index 2, name "project_id": converting NULL to uint is unsupported`)

// aclWalkNth returns the 1-based call number of method's first call after the
// walk's grant-row read of the folder (the second GetSecretACL), or of its first
// call at all when it precedes that (GetSecretAncestors), from an unfaulted run.
func aclWalkNth(t *testing.T, calls []faultstorage.CallRecord, method string) int {
	t.Helper()
	n, aclReads := 0, 0
	for _, rec := range calls {
		if rec.Method == "GetSecretACL" {
			aclReads++
		}
		if rec.Method != method {
			continue
		}
		n++
		if method == "GetSecretAncestors" || aclReads >= 2 {
			return n
		}
	}
	t.Fatalf("%s is not called by the walk (calls: %v)", method, calls)
	return 0
}

func TestSecretACLWalkScanFault_IsOutageClass(t *testing.T) {
	ctx := context.Background()
	c, db := newACLCore(t)
	folder := mkACLFolder(t, db, "acl-walk-folder", nil)
	sid := mkACLSecretInFolder(t, db, "acl-walk-secret", folder)
	// The grant sits on the folder, so the walk reads every row: the secret's own
	// ACL (none), the ancestor chain, the folder's ACL (the grant), the folder node
	// and the grantee's membership.
	require.NoError(t, c.GrantSecretACL(ctx, 99, folder, 55, []string{"secrets.read"}))

	type entry struct {
		name string
		call func(*KeyorixCore) (bool, error)
	}
	entries := []entry{
		{"AuthorizeSecret", func(k *KeyorixCore) (bool, error) { return k.AuthorizeSecret(ctx, 55, sid, "secrets.read") }},
		{"HasSecretACL", func(k *KeyorixCore) (bool, error) { return k.HasSecretACL(ctx, 55, sid, "secrets.read") }},
	}
	for _, e := range entries {
		probe := faultstorage.NewFaultyStorage(c.storage, nil)
		ok, err := e.call(newACLCoreWithStorage(c, probe))
		require.NoError(t, err, "%s: unfaulted", e.name)
		require.True(t, ok, "%s: precondition: the folder grant must allow", e.name)
		calls := probe.Calls()

		for _, method := range []string{"GetSecretAncestors", "GetSecretACL", "GetSecret", "IsProjectMember"} {
			t.Run(fmt.Sprintf("%s/%s", e.name, method), func(t *testing.T) {
				nth := aclWalkNth(t, calls, method)
				faulty := faultstorage.NewFaultyStorage(c.storage, &faultstorage.FaultSpec{
					Method: method, NthCall: nth, Kind: faultstorage.KindError, Err: errACLWalkScan,
				})
				ok, err := e.call(newACLCoreWithStorage(c, faulty))
				require.True(t, faulty.Fired(), "the %s#%d fault must fire, or this case proves nothing", method, nth)
				require.Error(t, err)
				assert.False(t, ok, "an outage must never grant")
				assert.True(t, IsAuthorizeTransient(ctx, err), "a scan fault on %s must answer 503 / Unavailable, not 403", method)
				assert.True(t, IsStorageReadUnavailable(err))
				assert.ErrorIs(t, err, errACLWalkScan, "the cause stays reachable for the server log")
				assert.NotContains(t, err.Error(), "project_id", "the text must repeat nothing of the cause")
			})
		}
	}

	// A positive not-found of the grant node (deleted under the walk) is a verdict,
	// not an outage: it still denies, and IsAuthorizeTransient leaves it a denial.
	probe := faultstorage.NewFaultyStorage(c.storage, nil)
	_, err := newACLCoreWithStorage(c, probe).HasSecretACL(ctx, 55, sid, "secrets.read")
	require.NoError(t, err)
	nth := aclWalkNth(t, probe.Calls(), "GetSecret")
	faulty := faultstorage.NewFaultyStorage(c.storage, &faultstorage.FaultSpec{
		Method: "GetSecret", NthCall: nth, Kind: faultstorage.KindError, Err: fmt.Errorf("secret not found: %w", gorm.ErrRecordNotFound),
	})
	ok, err := newACLCoreWithStorage(c, faulty).HasSecretACL(ctx, 55, sid, "secrets.read")
	require.True(t, faulty.Fired())
	require.Error(t, err)
	assert.False(t, ok)
	assert.False(t, IsAuthorizeTransient(ctx, err), "a positive not-found must stay a denial, not an outage")

	// Control: no fault, a member without any grant: a plain denial, not an outage.
	ok, err = c.AuthorizeSecret(ctx, 42, sid, "secrets.read")
	require.NoError(t, err)
	assert.False(t, ok)
}
