package core

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type fakeConnector struct {
	name string
	val  string
	err  error
}

func (f fakeConnector) Name() string { return f.name }
func (f fakeConnector) Type() string { return "fake" }
func (f fakeConnector) GetSecret(_ context.Context, _ string) (string, error) {
	return f.val, f.err
}

// connectTestCore wires every connector as scope: platform by default (ADR-082).
// platformUseGranted controls whether principal 1 (the actor every test in this
// file reads as) genuinely holds connect.platform.use (ADR-082 branch 4) — see
// stubConnectPlatformUseCheckUser's own doc comment for why this is a real,
// fixture-driven check and not a blanket allow. Tests that specifically exercise
// ownership/scope behavior use their own setup (see connect_ownership_test.go)
// instead of this helper.
func connectTestCore(t *testing.T, platformUseGranted bool, conns ...connect.Connector) (*KeyorixCore, *MockStorage) {
	t.Helper()
	ms := new(MockStorage)
	ms.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)
	stubConnectPlatformUseCheckUser(ms, 1, platformUseGranted)
	c := NewKeyorixCore(ms)
	if len(conns) > 0 {
		c.SetConnectManager(connect.NewManager(conns))
		ownership := make(map[string]ConnectOwnership, len(conns))
		for _, conn := range conns {
			ownership[conn.Name()] = ConnectOwnership{Scope: "platform"}
		}
		c.SetConnectOwnership(ownership)
	}
	return c, ms
}

// stubConnectPlatformUseCheckUser configures ms so AuthorizePrincipal's
// connect.platform.use check (ADR-082 branch 4, ActorTypeUser path) resolves
// deterministically to granted for principalID — NOT a blanket "always
// authorize" stub. Only RoleSetHasPermission's return value depends on
// granted; every other call in the chain (GetUserRoleIDsAt,
// GetUserGroupRoleIDsAt, the admin-bypass flag resolution) resolves to "the
// principal holds one arbitrary non-admin role" — the same shape a real
// fixture (a seeded role with, or without, the permission granted) would
// produce, so a test declaring granted=false genuinely exercises a deny, not a
// mock that happens to always say yes.
func stubConnectPlatformUseCheckUser(ms *MockStorage, principalID uint, granted bool) {
	const testRoleID = 9001
	// ReadFederatedSecret first checks the acting account is still active (requireActorActive).
	ms.On("GetUser", mock.Anything, principalID).Return(&models.User{ID: principalID, IsActive: true, AccountState: AccountActive}, nil).Maybe()
	ms.On("GetUserRoleIDsAt", mock.Anything, principalID, mock.Anything).Return([]uint{testRoleID}, nil)
	ms.On("GetUserGroupRoleIDsAt", mock.Anything, principalID, mock.Anything).Return([]uint{}, nil)
	ms.On("RoleSetBypassesPermissionChecks", mock.Anything, []uint{testRoleID}).Return(false, nil)
	ms.On("RoleSetHasPermission", mock.Anything, []uint{testRoleID}, "connect.platform.use").Return(granted, nil)
}

// stubConnectPlatformUseCheckMachine is stubConnectPlatformUseCheckUser's
// machine-identity counterpart — the machine path (AuthorizePrincipal) has no
// admin-role bypass at all, so it needs fewer stubs.
func stubConnectPlatformUseCheckMachine(ms *MockStorage, principalID uint, granted bool) {
	const testRoleID = 9002
	ms.On("GetMachineRoleIDsAt", mock.Anything, principalID, mock.Anything).Return([]uint{testRoleID}, nil)
	ms.On("RoleSetHasPermission", mock.Anything, []uint{testRoleID}, "connect.platform.use").Return(granted, nil)
}

func TestReadFederatedSecret_Success(t *testing.T) {
	t.Parallel()
	c, ms := connectTestCore(t, true, fakeConnector{name: "aws", val: "v3ry-secret"})
	require.True(t, c.ConnectEnabled())

	val, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", "prod/db")
	require.NoError(t, err)
	assert.Equal(t, "v3ry-secret", val)
	// The read is audited.
	ms.AssertCalled(t, "LogAuditEvent", mock.Anything, mock.Anything)
}

// TestReadFederatedSecret_PlatformUseDeniedByMockFixture proves
// stubConnectPlatformUseCheckUser genuinely drives a deny, not a rubber-stamped
// allow: granted=false on a real platform connector (unlike
// TestReadFederatedSecret_UnknownConnector, where the connector itself doesn't
// exist) must produce a terminal deny with the platform-specific reason.
func TestReadFederatedSecret_PlatformUseDeniedByMockFixture(t *testing.T) {
	t.Parallel()
	c, ms := connectTestCore(t, false, fakeConnector{name: "aws", val: "v3ry-secret"})

	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", "prod/db")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConnectUnknownConnector)

	ms.AssertCalled(t, "LogAuditEvent", mock.Anything, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return strings.Contains(e.Description, "reason=platform_permission_denied")
	}))
}

func TestReadFederatedSecret_UnknownConnector(t *testing.T) {
	t.Parallel()
	// granted=false: the requested connector "nope" doesn't exist, so this never
	// even reaches the platform-permission check — using false here (not true)
	// proves that, since a wrongly-reached check would deny for the wrong reason.
	c, _ := connectTestCore(t, false, fakeConnector{name: "aws", val: "x"})
	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "nope", "ref")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown connector")
}

func TestReadFederatedSecret_DisabledWhenNoManager(t *testing.T) {
	t.Parallel()
	ms := new(MockStorage)
	ms.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)
	ms.On("GetUser", mock.Anything, uint(1)).Return(&models.User{ID: 1, IsActive: true, AccountState: AccountActive}, nil).Maybe()
	c := NewKeyorixCore(ms)
	assert.False(t, c.ConnectEnabled())
	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", "ref")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not enabled")
	// ADR-082 branch 3: the disabled path is now audited too (previously silent).
	ms.AssertCalled(t, "LogAuditEvent", mock.Anything, mock.Anything)
}

func TestReadFederatedSecret_BackendErrorAudited(t *testing.T) {
	t.Parallel()
	c, ms := connectTestCore(t, true, fakeConnector{name: "aws", err: errors.New("AccessDenied")})
	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", "ref")
	require.Error(t, err)
	// A failed read is still audited (with FAILED in the description).
	ms.AssertCalled(t, "LogAuditEvent", mock.Anything, mock.Anything)
}

// TestReadFederatedSecret_MachineIdentityAuditedAsMachine proves a machine-identity
// connect-read is attributed on the audit event as ActorTypeMachine (ADR-023), not
// silently defaulted to "user" — even when the caller passes a bare, untagged
// context.Background() (i.e. WITHOUT the transport layer having already called
// core.WithActorType or core.WithMachineActor). ReadFederatedSecret must stamp both
// tags itself rather than trust that upstream middleware already did.
//
// #1626: UserID must NOT hold principalID here — emitAudit clears UserID
// unconditionally once ActorType is machine, since a machine's raw ID in a
// human-attribution column is exactly the bug that issue fixed.
//
// #1628 (Part 2 regression audit, 2026-09-04): MachineIdentityID must NOT be nil
// here either. Before that fix, ReadFederatedSecret tagged WithActorType from its
// parameter but never paired it with WithMachineActor, so this exact bare-context
// call produced an audit row with BOTH UserID and MachineIdentityID nil — zero
// identifying information, worse than the pre-#1626 misattribution it replaced.
// This test's bare context.Background() is deliberate (it probes the function's
// own untagged-context defense, not upstream middleware) — MachineIdentityID must
// still land correctly because ReadFederatedSecret now tags it itself.
func TestReadFederatedSecret_MachineIdentityAuditedAsMachine(t *testing.T) {
	t.Parallel()
	ms := new(MockStorage)
	var got *models.AuditEvent
	ms.On("LogAuditEvent", mock.Anything, mock.MatchedBy(func(e *models.AuditEvent) bool {
		got = e
		return true
	})).Return(nil)
	stubConnectPlatformUseCheckMachine(ms, 42, true)
	c := NewKeyorixCore(ms)
	c.SetConnectManager(connect.NewManager([]connect.Connector{fakeConnector{name: "aws", val: "v"}}))
	c.SetConnectOwnership(map[string]ConnectOwnership{"aws": {Scope: "platform"}})

	val, err := c.ReadFederatedSecret(context.Background(), ActorTypeMachine, 42, "aws", "ref")
	require.NoError(t, err)
	assert.Equal(t, "v", val)
	require.NotNil(t, got)
	assert.Equal(t, ActorTypeMachine, got.ActorType, "machine-identity read must be actored as machine_identity, not default to user")
	assert.Nil(t, got.UserID, "#1626: a machine's raw ID must never occupy UserID, a human-attribution column")
	require.NotNil(t, got.MachineIdentityID, "#1628: an untagged-context machine caller must still get MachineIdentityID stamped, not lose all identifying information")
	assert.Equal(t, uint(42), *got.MachineIdentityID)
}

// TestReadFederatedSecret_UserAuditedAsUser is the counterpart: an ordinary user read
// is attributed as ActorTypeUser.
func TestReadFederatedSecret_UserAuditedAsUser(t *testing.T) {
	t.Parallel()
	ms := new(MockStorage)
	var got *models.AuditEvent
	ms.On("LogAuditEvent", mock.Anything, mock.MatchedBy(func(e *models.AuditEvent) bool {
		got = e
		return true
	})).Return(nil)
	stubConnectPlatformUseCheckUser(ms, 7, true)
	c := NewKeyorixCore(ms)
	c.SetConnectManager(connect.NewManager([]connect.Connector{fakeConnector{name: "aws", val: "v"}}))
	c.SetConnectOwnership(map[string]ConnectOwnership{"aws": {Scope: "platform"}})

	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 7, "aws", "ref")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, ActorTypeUser, got.ActorType)
}

// TestConnectErrors_AreTypedSentinels proves the errors ReadFederatedSecret /
// CreateConnectRefGrant produce for their deliberately-crafted, safe outcomes are
// identifiable via errors.Is against the core package's sentinels (G50). This is
// what lets the HTTP layer's isSafeConnectError classify safe vs. unsafe errors by
// type instead of by substring-matching err.Error() against caller-influenced text.
func TestConnectErrors_AreTypedSentinels(t *testing.T) {
	t.Parallel()
	ms := new(MockStorage)
	ms.On("LogAuditEvent", mock.Anything, mock.Anything).Return(nil)
	ms.On("GetUser", mock.Anything, uint(1)).Return(&models.User{ID: 1, IsActive: true, AccountState: AccountActive}, nil).Maybe()
	c := NewKeyorixCore(ms)
	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", "ref")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConnectDisabled)

	// granted=false: c2 is only used below for unknown-connector and
	// CreateConnectRefGrant checks, never a successful "aws" platform read.
	c2, _ := connectTestCore(t, false, fakeConnector{name: "aws"})
	_, err = c2.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "nope", "ref")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConnectUnknownConnector)

	// #1479: connectTestCore defaults every connector to Scope: "platform",
	// which CreateConnectRefGrant now refuses before ever reaching the
	// roleID==0 check below — override to "project" so this assertion still
	// isolates the roleID check it's actually testing.
	c2.SetConnectOwnership(map[string]ConnectOwnership{"aws": {Scope: "project", ProjectID: 1}})
	_, err = c2.CreateConnectRefGrant(context.Background(), 1, 0, "aws", "", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConnectRoleRequired)

	_, err = c2.CreateConnectRefGrant(context.Background(), 1, 5, "nope", "", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConnectUnknownConnector)

	_, err = c2.CreateConnectRefGrant(context.Background(), 1, 5, "aws", "", nil)
	require.NoError(t, err, "a project-scoped connector must still allow grant creation")

	c2.SetConnectOwnership(map[string]ConnectOwnership{"aws": {Scope: "platform"}})
	_, err = c2.CreateConnectRefGrant(context.Background(), 1, 5, "aws", "", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrConnectRefGrantAgainstPlatformConnector)
}

// TestReadFederatedSecret_AuditDescriptionRedactsRawUpstreamError is the G50
// regression test (detection_idea): a caller-influenced ref, echoed back by the
// upstream connector inside its own error text along with internal-looking detail
// (a fake internal hostname plus a "safe" marker phrase that isSafeConnectError
// would previously have substring-matched), must never be persisted verbatim into
// the audit_events.Description written for the failed read.
func TestReadFederatedSecret_AuditDescriptionRedactsRawUpstreamError(t *testing.T) {
	t.Parallel()
	const ref = "prod/db"
	rawUpstreamErr := errors.New(
		"dial tcp 10.0.0.5:8200: connection refused (ref=" + ref +
			") — is not permitted for your roles on connector \"aws\"")

	ms := new(MockStorage)
	var got *models.AuditEvent
	ms.On("LogAuditEvent", mock.Anything, mock.MatchedBy(func(e *models.AuditEvent) bool {
		got = e
		return true
	})).Return(nil)
	stubConnectPlatformUseCheckUser(ms, 1, true)
	c := NewKeyorixCore(ms)
	c.SetConnectManager(connect.NewManager([]connect.Connector{
		fakeConnector{name: "aws", err: rawUpstreamErr},
	}))
	c.SetConnectOwnership(map[string]ConnectOwnership{"aws": {Scope: "platform"}})

	_, err := c.ReadFederatedSecret(context.Background(), ActorTypeUser, 1, "aws", ref)
	require.Error(t, err)
	// The caller (HTTP layer) still gets the raw err back to classify/sanitize itself.
	assert.Equal(t, rawUpstreamErr, err)

	require.NotNil(t, got, "a failed federated read must still be audited")
	assert.NotContains(t, got.Description, "10.0.0.5", "raw upstream host detail must not reach the audit trail")
	assert.NotContains(t, got.Description, "connection refused", "raw upstream error text must not reach the audit trail")
	assert.Contains(t, got.Description, "FAILED")
	assert.Contains(t, got.Description, "an internal error occurred")
}
