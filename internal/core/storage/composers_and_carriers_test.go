package storage_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// --- UserRoleGrant.AppliesAt -------------------------------------------------

func TestUserRoleGrantAppliesAt(t *testing.T) {
	scope := storage.Scope{ProjectID: 7, EnvironmentID: 3}
	for _, tc := range []struct {
		name  string
		grant storage.UserRoleGrant
		want  bool
	}{
		{"global grant applies anywhere", storage.UserRoleGrant{}, true},
		{"same project", storage.UserRoleGrant{ProjectID: 7}, true},
		{"other project", storage.UserRoleGrant{ProjectID: 8}, false},
		{"same environment", storage.UserRoleGrant{EnvironmentID: 3}, true},
		{"other environment", storage.UserRoleGrant{EnvironmentID: 4}, false},
		{"project and environment both match", storage.UserRoleGrant{ProjectID: 7, EnvironmentID: 3}, true},
		{"project matches, environment does not", storage.UserRoleGrant{ProjectID: 7, EnvironmentID: 4}, false},
		{"group grant from the same project", storage.UserRoleGrant{ViaGroup: true, MemberProjectID: 7}, true},
		{"group grant from another project", storage.UserRoleGrant{ViaGroup: true, MemberProjectID: 8}, false},
		{"group grant with no member project", storage.UserRoleGrant{ViaGroup: true}, true},
		// MemberProjectID only narrows a group grant; a direct grant ignores it.
		{"direct grant ignores MemberProjectID", storage.UserRoleGrant{MemberProjectID: 8}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.grant.AppliesAt(scope))
		})
	}
}

// --- ComposeUserPermissionAt / ComposeMachinePermissionAt --------------------

type fakeRoleReads struct {
	direct, viaGroups, machine []uint
	bypass, has                bool
	errDirect, errGroups       error
	errBypass, errHas          error
	errMachine                 error
	calls                      []string
}

func (f *fakeRoleReads) GetUserRoleIDsAt(context.Context, uint, storage.Scope) ([]uint, error) {
	f.calls = append(f.calls, "direct")
	return f.direct, f.errDirect
}

func (f *fakeRoleReads) GetUserGroupRoleIDsAt(context.Context, uint, storage.Scope) ([]uint, error) {
	f.calls = append(f.calls, "groups")
	return f.viaGroups, f.errGroups
}

func (f *fakeRoleReads) RoleSetBypassesPermissionChecks(context.Context, []uint) (bool, error) {
	f.calls = append(f.calls, "bypass")
	return f.bypass, f.errBypass
}

func (f *fakeRoleReads) RoleSetHasPermission(context.Context, []uint, string) (bool, error) {
	f.calls = append(f.calls, "has")
	return f.has, f.errHas
}

func (f *fakeRoleReads) GetMachineRoleIDsAt(context.Context, uint, storage.Scope) ([]uint, error) {
	f.calls = append(f.calls, "machine")
	return f.machine, f.errMachine
}

// The combined reads forward to the composers over the fake itself, so the
// per-statement overrides above stay the only source of truth (the shape
// TestRoleReadWrappersForwardTheCombinedRoleRead requires of such a double).
func (f *fakeRoleReads) ResolveUserPermissionAt(ctx context.Context, userID uint, scope storage.Scope, permission string) (*storage.PrincipalPermission, error) {
	return storage.ComposeUserPermissionAt(ctx, f, userID, scope, permission)
}

func (f *fakeRoleReads) ResolveMachinePermissionAt(ctx context.Context, machineID uint, scope storage.Scope, permission string) (*storage.PrincipalPermission, error) {
	return storage.ComposeMachinePermissionAt(ctx, f, machineID, scope, permission)
}

func TestComposeUserPermissionAt(t *testing.T) {
	ctx := context.Background()
	scope := storage.Scope{ProjectID: 1}
	boom := errors.New("storage fault")

	t.Run("no roles: no permission, and no permission query is made", func(t *testing.T) {
		f := &fakeRoleReads{}
		got, err := storage.ComposeUserPermissionAt(ctx, f, 1, scope, "secret.read")
		require.NoError(t, err)
		assert.Empty(t, got.RoleIDs)
		assert.False(t, got.HasPermission)
		assert.False(t, got.BypassesPermissionChecks)
		assert.Equal(t, []string{"direct", "groups"}, f.calls)
	})

	t.Run("direct and group roles are merged without duplicates, order kept", func(t *testing.T) {
		f := &fakeRoleReads{direct: []uint{3, 1}, viaGroups: []uint{1, 2, 3}, has: true}
		got, err := storage.ComposeUserPermissionAt(ctx, f, 1, scope, "secret.read")
		require.NoError(t, err)
		assert.Equal(t, []uint{3, 1, 2}, got.RoleIDs)
		assert.True(t, got.HasPermission)
		assert.False(t, got.BypassesPermissionChecks)
	})

	t.Run("a bypass role short-circuits the permission query", func(t *testing.T) {
		f := &fakeRoleReads{direct: []uint{1}, bypass: true}
		got, err := storage.ComposeUserPermissionAt(ctx, f, 1, scope, "secret.read")
		require.NoError(t, err)
		assert.True(t, got.BypassesPermissionChecks)
		assert.False(t, got.HasPermission, "bypass is reported on its own; HasPermission is not computed")
		assert.NotContains(t, f.calls, "has")
	})

	t.Run("roles without the permission are not granted it", func(t *testing.T) {
		f := &fakeRoleReads{direct: []uint{1}}
		got, err := storage.ComposeUserPermissionAt(ctx, f, 1, scope, "secret.delete")
		require.NoError(t, err)
		assert.False(t, got.HasPermission)
	})

	// Every storage fault denies with an error and never yields a partial grant.
	for _, tc := range []struct {
		name string
		f    *fakeRoleReads
	}{
		{"direct roles read", &fakeRoleReads{errDirect: boom}},
		{"group roles read", &fakeRoleReads{direct: []uint{1}, errGroups: boom}},
		{"bypass read", &fakeRoleReads{direct: []uint{1}, errBypass: boom}},
		{"permission read", &fakeRoleReads{direct: []uint{1}, errHas: boom}},
	} {
		t.Run("fault in "+tc.name, func(t *testing.T) {
			got, err := storage.ComposeUserPermissionAt(ctx, tc.f, 1, scope, "secret.read")
			require.ErrorIs(t, err, boom)
			assert.Nil(t, got)
		})
	}
}

func TestComposeMachinePermissionAt(t *testing.T) {
	ctx := context.Background()
	scope := storage.Scope{ProjectID: 1}
	boom := errors.New("storage fault")

	t.Run("no roles: no permission, and no permission query is made", func(t *testing.T) {
		f := &fakeRoleReads{}
		got, err := storage.ComposeMachinePermissionAt(ctx, f, 9, scope, "secret.read")
		require.NoError(t, err)
		assert.False(t, got.HasPermission)
		assert.Equal(t, []string{"machine"}, f.calls)
	})

	t.Run("machine roles carry the permission verdict, and never a bypass", func(t *testing.T) {
		f := &fakeRoleReads{machine: []uint{4, 5}, has: true}
		got, err := storage.ComposeMachinePermissionAt(ctx, f, 9, scope, "secret.read")
		require.NoError(t, err)
		assert.Equal(t, []uint{4, 5}, got.RoleIDs)
		assert.True(t, got.HasPermission)
		assert.False(t, got.BypassesPermissionChecks)
		assert.NotContains(t, f.calls, "bypass", "a machine principal never bypasses permission checks")
	})

	t.Run("fault reading the roles", func(t *testing.T) {
		got, err := storage.ComposeMachinePermissionAt(ctx, &fakeRoleReads{errMachine: boom}, 9, scope, "secret.read")
		require.ErrorIs(t, err, boom)
		assert.Nil(t, got)
	})

	t.Run("fault reading the permission", func(t *testing.T) {
		got, err := storage.ComposeMachinePermissionAt(ctx, &fakeRoleReads{machine: []uint{4}, errHas: boom}, 9, scope, "secret.read")
		require.ErrorIs(t, err, boom)
		assert.Nil(t, got)
	})
}

// --- ReadPathPrefetch --------------------------------------------------------

func TestReadPathPrefetch_CarrierOnContext(t *testing.T) {
	assert.Nil(t, storage.ReadPathPrefetchFrom(context.Background()), "no carrier unless a gate declared one")

	ctx := storage.NewReadPathPrefetch(context.Background(), 9, true)
	p := storage.ReadPathPrefetchFrom(ctx)
	require.NotNil(t, p)
	assert.Equal(t, uint(9), p.MachineID)
	assert.True(t, p.WantScheduleVersion)
	assert.Zero(t, p.TakeFoldTarget(), "a plain carrier has no fold target")

	fctx := storage.NewReadPathPrefetchFolding(context.Background(), 9, false, 42)
	fp := storage.ReadPathPrefetchFrom(fctx)
	require.NotNil(t, fp)
	assert.False(t, fp.WantScheduleVersion)
	assert.Equal(t, uint(42), fp.TakeFoldTarget())
	assert.Zero(t, fp.TakeFoldTarget(), "at most one credential lookup per request is folded")
}

func TestReadPathPrefetch_PermissionIsTakenOnceAndOnlyForItsPrincipalAndScope(t *testing.T) {
	p := storage.ReadPathPrefetchFrom(storage.NewReadPathPrefetch(context.Background(), 9, false))
	scope := storage.Scope{ProjectID: 1, EnvironmentID: 2}
	parked := &storage.PrefetchedPermission{MachineID: 9, Scope: scope, Rows: "rows"}

	p.Park(parked, nil)
	assert.Nil(t, p.TakePermission(10, scope), "another machine must not be served this read")
	assert.Nil(t, p.TakePermission(9, storage.Scope{ProjectID: 1, EnvironmentID: 3}), "another scope must not be served this read")
	assert.Same(t, parked, p.TakePermission(9, scope), "a mismatching take leaves the parked value alone")
	assert.Nil(t, p.TakePermission(9, scope), "taken at most once")
}

func TestReadPathPrefetch_DropPermissionNeverServesALaterAuthorization(t *testing.T) {
	p := storage.ReadPathPrefetchFrom(storage.NewReadPathPrefetch(context.Background(), 9, false))
	scope := storage.Scope{ProjectID: 1}
	p.Park(&storage.PrefetchedPermission{MachineID: 9, Scope: scope}, &storage.PrefetchedScheduleVersion{SecretID: 5})

	p.DropPermission()
	assert.Nil(t, p.TakePermission(9, scope))
	assert.NotNil(t, p.TakeScheduleVersion(5), "dropping the permission leaves the schedule read")
}

func TestReadPathPrefetch_ScheduleVersionIsTakenOnceForItsSecret(t *testing.T) {
	p := storage.ReadPathPrefetchFrom(storage.NewReadPathPrefetch(context.Background(), 9, true))
	parked := &storage.PrefetchedScheduleVersion{SecretID: 5, State: "state"}

	assert.Nil(t, p.TakeScheduleVersion(5), "nothing parked yet")
	p.Park(nil, parked)
	assert.Nil(t, p.TakeScheduleVersion(6), "another secret must not be served this read")
	assert.Same(t, parked, p.TakeScheduleVersion(5))
	assert.Nil(t, p.TakeScheduleVersion(5), "taken at most once")

	p.Park(&storage.PrefetchedPermission{MachineID: 9}, parked)
	p.Park(nil, nil)
	assert.Nil(t, p.TakeScheduleVersion(5), "Park replaces whatever was parked earlier")
}

func TestReadPathPrefetch_NodeStampIsClearedEvenWhenItDoesNotMatch(t *testing.T) {
	p := storage.ReadPathPrefetchFrom(storage.NewReadPathPrefetch(context.Background(), 9, false))
	stamp := &storage.PrefetchedNodeStamp{SecretID: 5, MachineID: 9}

	p.ParkNodeStamp(stamp)
	assert.Same(t, stamp, p.TakeNodeStamp(5, 9))
	assert.Nil(t, p.TakeNodeStamp(5, 9), "taken at most once")

	// The first secret read of the request uses the stamp or discards it, so a
	// later read for the right secret cannot pick up a stale one.
	p.ParkNodeStamp(stamp)
	assert.Nil(t, p.TakeNodeStamp(6, 9), "another secret")
	assert.Nil(t, p.TakeNodeStamp(5, 9), "a mismatched take discards the stamp")

	p.ParkNodeStamp(stamp)
	assert.Nil(t, p.TakeNodeStamp(5, 10), "another machine")
	assert.Nil(t, p.TakeNodeStamp(5, 9))
}

// --- ComposeSessionAuthLiveness ----------------------------------------------

type fakeSessionReads struct {
	user    *models.User
	session *models.Session
	userErr error
	sessErr error
}

func (f fakeSessionReads) GetUser(context.Context, uint) (*models.User, error) {
	return f.user, f.userErr
}

func (f fakeSessionReads) GetSessionByID(context.Context, uint) (*models.Session, error) {
	return f.session, f.sessErr
}

func TestComposeSessionAuthLiveness(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	rotated, expires, absolute := now.Add(-time.Minute), now.Add(time.Hour), now.Add(24*time.Hour)

	t.Run("both reads succeed: the fields the auth gate needs are copied", func(t *testing.T) {
		got := storage.ComposeSessionAuthLiveness(ctx, fakeSessionReads{
			user: &models.User{ID: 3, IsActive: true, AccountState: "active"},
			session: &models.Session{
				ID: 8, UserID: 3, SessionToken: "hash",
				RotatedAt: &rotated, ExpiresAt: &expires, AbsoluteExpiresAt: &absolute,
			},
		}, 3, 8)
		require.NoError(t, got.UserErr)
		require.NoError(t, got.SessionErr)
		assert.Equal(t, &storage.SessionAuthUser{ID: 3, IsActive: true, AccountState: "active"}, got.User)
		require.NotNil(t, got.Session)
		assert.Equal(t, uint(8), got.Session.ID)
		assert.Equal(t, uint(3), got.Session.UserID)
		assert.Equal(t, "hash", got.Session.SessionToken)
		assert.Equal(t, &rotated, got.Session.RotatedAt)
		assert.Equal(t, &expires, got.Session.ExpiresAt)
		assert.Equal(t, &absolute, got.Session.AbsoluteExpiresAt)
	})

	t.Run("a failed read is reported per read and never leaves a half-filled record", func(t *testing.T) {
		boom := errors.New("storage fault")
		got := storage.ComposeSessionAuthLiveness(ctx, fakeSessionReads{userErr: boom, session: &models.Session{ID: 8}}, 3, 8)
		require.ErrorIs(t, got.UserErr, boom)
		assert.Nil(t, got.User)
		assert.NotNil(t, got.Session, "the other read is independent")
		assert.NoError(t, got.SessionErr)

		got = storage.ComposeSessionAuthLiveness(ctx, fakeSessionReads{user: &models.User{ID: 3}, sessErr: boom}, 3, 8)
		require.ErrorIs(t, got.SessionErr, boom)
		assert.Nil(t, got.Session)
		assert.NotNil(t, got.User)
		assert.NoError(t, got.UserErr)
	})
}

// --- ContentionSignal --------------------------------------------------------

func TestContentionSignal(t *testing.T) {
	var nilSignal *storage.ContentionSignal
	assert.False(t, nilSignal.Hit(), "a nil signal never reports a hit")

	assert.Nil(t, storage.ContentionSignalFrom(context.Background()))
	storage.NoteWriteContention(context.Background()) // no signal on the context: a no-op, not a panic

	ctx, sig := storage.WithContentionSignal(context.Background())
	assert.Same(t, sig, storage.ContentionSignalFrom(ctx))
	assert.False(t, sig.Hit())
	storage.NoteWriteContention(ctx)
	assert.True(t, sig.Hit())

	assert.True(t, storage.IsWriteContention(storage.ErrSQLiteWriteContention))
	assert.True(t, storage.IsWriteContention(fmt.Errorf("commit: %w", storage.ErrSQLiteWriteContention)))
	assert.False(t, storage.IsWriteContention(errors.New("other")))
	assert.False(t, storage.IsWriteContention(nil))
}

// --- Activity lookback bounds ------------------------------------------------

func TestActivityLookback(t *testing.T) {
	assert.Equal(t, storage.ActivityLookbackDefaultDays, storage.ActivityLookbackDays(0))
	assert.Equal(t, storage.ActivityLookbackDefaultDays, storage.ActivityLookbackDays(-5))
	assert.Equal(t, 30, storage.ActivityLookbackDays(30))
	assert.Equal(t, storage.ActivityLookbackMaxDays, storage.ActivityLookbackDays(storage.ActivityLookbackMaxDays))
	assert.Equal(t, storage.ActivityLookbackMaxDays, storage.ActivityLookbackDays(10_000), "above the maximum is cut to it")

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, now.AddDate(0, 0, -30), storage.ActivityLookbackSince(now, 30))
	assert.Equal(t, now.AddDate(0, 0, -storage.ActivityLookbackDefaultDays), storage.ActivityLookbackSince(now, 0))
}

func TestClampActivitySince(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	floor := storage.ActivityLookbackSince(now, storage.ActivityLookbackMaxDays)

	assert.Equal(t, floor, storage.ClampActivitySince(now, time.Time{}), "a zero since is raised to the maximum lookback")
	assert.Equal(t, floor, storage.ClampActivitySince(now, floor.Add(-time.Hour)), "an older since cannot widen the scan")
	assert.Equal(t, floor, storage.ClampActivitySince(now, floor), "the bound itself is inside the window")

	inside := now.Add(-48 * time.Hour)
	assert.Equal(t, inside, storage.ClampActivitySince(now, inside))

	// A since in another zone is returned as the same instant in UTC.
	zone := time.FixedZone("x", 5*3600)
	got := storage.ClampActivitySince(now, inside.In(zone))
	assert.True(t, got.Equal(inside))
	assert.Equal(t, time.UTC, got.Location())
}

func TestIsSecretACLNotFound(t *testing.T) {
	assert.False(t, storage.IsSecretACLNotFound(nil))
	assert.True(t, storage.IsSecretACLNotFound(storage.ErrSecretACLNotFound))
	assert.True(t, storage.IsSecretACLNotFound(fmt.Errorf("get acl: %w", storage.ErrSecretACLNotFound)))
	assert.False(t, storage.IsSecretACLNotFound(errors.New("record not found")), "matched by sentinel, never by text")
}
