package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func newImpersonationCore(store *MockStorage) *KeyorixCore {
	fixed := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	return &KeyorixCore{storage: store, now: func() time.Time { return fixed }}
}

// deniedEventMatcher builds a mock.MatchedBy predicate asserting that a
// refused StartImpersonation attempt was audited as a distinct
// impersonation.start_failed event (Success=false), attributed to both the
// admin who attempted it (ImpersonatedBy) and the target they tried to reach
// (ActingAs), with descSubstr present in the human-readable reason.
func deniedEventMatcher(adminID, targetID uint, descSubstr string) func(*models.AuditEvent) bool {
	return func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationStartFailed &&
			e.Success != nil && !*e.Success &&
			e.Impersonation &&
			e.ImpersonatedBy != nil && *e.ImpersonatedBy == adminID &&
			e.ActingAs != nil && *e.ActingAs == targetID &&
			strings.Contains(e.Description, descSubstr)
	}
}

func TestStartImpersonation_Success(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()

	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "alice", IsActive: true, AccountState: AccountActive}, nil)
	// The target-rank guard discovers every scope the target holds a role at (it
	// holds none here), so no per-scope admin comparison ever runs.
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return(nil, nil)
	store.On("CreateSession", ctx, mock.MatchedBy(func(s *models.Session) bool {
		return s.UserID == 2 && s.ImpersonatedBy != nil && *s.ImpersonatedBy == 1 &&
			s.ImpersonationStartedAt != nil
	})).Return(&models.Session{ID: 99, UserID: 2, SessionToken: "tok"}, nil)
	store.On("LogAuditEvent", ctx, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationStart && e.Impersonation &&
			e.ImpersonatedBy != nil && *e.ImpersonatedBy == 1 &&
			e.ActingAs != nil && *e.ActingAs == 2
	})).Return(nil)

	session, target, err := c.StartImpersonation(ctx, 1, 2, "1.2.3.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if session.SessionToken != "tok" || target.Username != "alice" {
		t.Errorf("unexpected result: session=%v target=%v", session, target)
	}
	store.AssertExpectations(t)
}

func TestStartImpersonation_RejectsSelf(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	// A refused attempt must still be audited (Success=false) — otherwise a
	// blocked privilege-escalation attempt (or repeated probing) is invisible
	// to security monitoring, which only ever sees successful impersonations.
	store.On("LogAuditEvent", ctx, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationStartFailed &&
			e.Success != nil && !*e.Success &&
			e.Impersonation &&
			e.ImpersonatedBy != nil && *e.ImpersonatedBy == 5 &&
			e.ActingAs != nil && *e.ActingAs == 5
	})).Return(nil)
	if _, _, err := c.StartImpersonation(ctx, 5, 5, ""); err == nil {
		t.Fatal("expected an error impersonating yourself")
	}
	store.AssertExpectations(t)
}

// A request carrying a least-privilege PAT restriction may not start impersonation —
// otherwise the impersonation session (which carries no restriction) would launder the
// PAT's bound and act as the target with full permissions.
func TestStartImpersonation_RejectsRestrictedPAT(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := WithPATRestriction(context.Background(), &PATRestriction{Permissions: []string{"users.*"}})
	store.On("LogAuditEvent", ctx, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationStartFailed &&
			e.Success != nil && !*e.Success &&
			e.ImpersonatedBy != nil && *e.ImpersonatedBy == 1 &&
			e.ActingAs != nil && *e.ActingAs == 2
	})).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	if err == nil || !strings.Contains(err.Error(), "restricted access token") {
		t.Fatalf("expected a restricted-token rejection, got %v", err)
	}
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertExpectations(t)
}

// #G07: an UNRESTRICTED PAT (or any other non-interactive credential) must not
// be able to start impersonation either — patRestrictionFromContext alone
// can't tell an unrestricted PAT apart from a session (both carry nil), so
// the restricted-PAT check above misses this case entirely.
func TestStartImpersonation_RejectsNonSessionAuth(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := WithSessionAuth(context.Background(), false)
	store.On("LogAuditEvent", ctx, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationStartFailed &&
			e.Success != nil && !*e.Success &&
			e.ImpersonatedBy != nil && *e.ImpersonatedBy == 1 &&
			e.ActingAs != nil && *e.ActingAs == 2
	})).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	if err == nil || !strings.Contains(err.Error(), "interactive session") {
		t.Fatalf("expected a non-session-auth rejection, got %v", err)
	}
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertExpectations(t)
}

// A genuine interactive session (the untagged/default case, and the explicit
// true case) is unaffected by the #G07 check.
func TestStartImpersonation_AllowsSessionAuth(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := WithSessionAuth(context.Background(), true)
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "alice", IsActive: true, AccountState: AccountActive}, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return(nil, nil)
	store.On("CreateSession", ctx, mock.Anything).Return(&models.Session{ID: 1, UserID: 2, SessionToken: "tok"}, nil)
	store.On("LogAuditEvent", ctx, mock.Anything).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	require.NoError(t, err)
}

// A suspended/inactive target cannot be impersonated (the session would be dead on
// arrival and only emit a misleading audit event).
func TestStartImpersonation_RejectsInactiveTarget(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "alice", IsActive: false}, nil)
	// The refusal must be audited too — an attempt against a suspended/inactive
	// account is exactly the kind of probing a defender needs visibility into.
	store.On("LogAuditEvent", ctx, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationStartFailed &&
			e.Success != nil && !*e.Success &&
			e.Impersonation &&
			e.ImpersonatedBy != nil && *e.ImpersonatedBy == 1 &&
			e.ActingAs != nil && *e.ActingAs == 2 &&
			strings.Contains(e.Description, "suspended or inactive")
	})).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	if err == nil || !strings.Contains(err.Error(), "suspended or inactive") {
		t.Fatalf("expected an inactive-target rejection, got %v", err)
	}
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertExpectations(t)
}

// A non-admin caller cannot impersonate a global admin (privilege escalation guard).
func TestStartImpersonation_RejectsAdminTargetForNonAdminCaller(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "helpdesk"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "root", IsActive: true, AccountState: AccountActive}, nil)
	// Target (id 2) holds the admin role globally; caller (id 1) holds nothing.
	store.On("GetRoleByName", ctx, mock.Anything).Return(&models.Role{ID: 7, Name: "admin"}, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{{}}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return([]storage.UserRoleGrant{{RoleID: 7}}, nil)
	store.On("GetUserRoleIDsAt", ctx, uint(1), mock.Anything).Return([]uint{}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), mock.Anything).Return([]uint{}, nil)
	// S1 sweep (CLI-split inventory #2012): this fixture's "admin" role
	// deliberately does NOT carry BypassesPermissionChecks (the grant above has
	// Bypass false) — the ceiling's bypass check must resolve false here so the
	// (unaffected) #G05 permission-comparison path below still runs.
	store.On("RoleSetBypassesPermissionChecks", ctx, mock.Anything).Return(false, nil)
	// #G05: the ceiling now compares the target's ACTUAL bundled permissions
	// (not the "admin" role name itself) against what the caller can exercise.
	store.On("GetRolePermissions", ctx, uint(7)).Return([]*models.Permission{{Name: "system.write"}}, nil)
	// The admin-rank-ceiling denial (#165/#G05) is the most security-critical
	// refusal of all — a blocked privilege-escalation attempt against a
	// higher-authority target must be audited, not silently swallowed.
	deniedMatcher := deniedEventMatcher(1, 2, "rank ceiling")
	store.On("LogAuditEvent", ctx, mock.MatchedBy(deniedMatcher)).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	if err == nil || !strings.Contains(err.Error(), "which you do not also hold") {
		t.Fatalf("expected an admin-target rejection, got %v", err)
	}
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	// GetRoleByName is set up speculatively by this test but the current ceiling
	// implementation doesn't always exercise it, so assert the specific audit
	// call was made rather than the full (and unrelated to this fix) mock set.
	store.AssertCalled(t, "LogAuditEvent", ctx, mock.MatchedBy(deniedMatcher))
}

// A non-admin caller cannot impersonate a target who holds an admin-tier role
// scoped to a single PROJECT (never itself flagged "global admin") — the
// scope-aware gap #165 closes beyond the older global-only check.
func TestStartImpersonation_RejectsProjectScopedAdminTargetForNonAdminCaller(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	projScope := Scope{ProjectID: 7}
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "helpdesk"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "proj-admin", IsActive: true, AccountState: AccountActive}, nil)
	// Target (id 2) holds project_admin at project 7 only; caller (id 1) holds nothing.
	store.On("GetRoleByName", ctx, mock.Anything).Return(&models.Role{ID: 8, Name: "project_admin"}, nil)
	// This fixture's project_admin role does NOT carry BypassesPermissionChecks
	// (unlike TestStartImpersonation_AllowsProjectScopedAdminTargetForSameScopeAdminCaller's
	// role 8; the target's grant has Bypass false) — the ceiling's bypass check
	// must resolve false so the #G05 permission-comparison path below is what
	// actually refuses.
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{projScope}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return([]storage.UserRoleGrant{{RoleID: 8, ProjectID: 7}}, nil)
	store.On("GetUserRoleIDsAt", ctx, uint(1), projScope).Return([]uint{}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), projScope).Return([]uint{}, nil)
	store.On("GetRolePermissions", ctx, uint(8)).Return([]*models.Permission{{Name: "roles.assign"}}, nil)
	deniedMatcher := deniedEventMatcher(1, 2, "rank ceiling")
	store.On("LogAuditEvent", ctx, mock.MatchedBy(deniedMatcher)).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	if err == nil || !strings.Contains(err.Error(), "which you do not also hold") {
		t.Fatalf("expected a project-scoped admin-target rejection, got %v", err)
	}
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertCalled(t, "LogAuditEvent", ctx, mock.MatchedBy(deniedMatcher))
}

// A caller who ALSO holds project_admin at the target's exact project scope may
// impersonate a project-scoped admin target — the ceiling is satisfied, not
// unconditionally blocked.
func TestStartImpersonation_AllowsProjectScopedAdminTargetForSameScopeAdminCaller(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	projScope := Scope{ProjectID: 7}
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "other-proj-admin"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "proj-admin", IsActive: true, AccountState: AccountActive}, nil)
	// ADR-084: role 8 (project_admin) bypasses via the structural flag now (the
	// target's grant carries it; the caller's role set is asked for it).
	store.On("RoleSetBypassesPermissionChecks", ctx, []uint{8}).Return(true, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{projScope}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return([]storage.UserRoleGrant{{RoleID: 8, ProjectID: 7, Bypass: true}}, nil)
	// Caller also holds project_admin at the SAME project scope.
	store.On("GetUserRoleIDsAt", ctx, uint(1), projScope).Return([]uint{8}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), projScope).Return([]uint{}, nil)
	store.On("GetRolePermissions", ctx, uint(8)).Return([]*models.Permission{{Name: "roles.assign"}}, nil)
	store.On("CreateSession", ctx, mock.MatchedBy(func(s *models.Session) bool {
		return s.UserID == 2 && s.ImpersonatedBy != nil && *s.ImpersonatedBy == 1
	})).Return(&models.Session{ID: 100, UserID: 2, SessionToken: "tok2"}, nil)
	store.On("LogAuditEvent", ctx, mock.Anything).Return(nil)

	session, target, err := c.StartImpersonation(ctx, 1, 2, "")
	require.NoError(t, err)
	require.Equal(t, "tok2", session.SessionToken)
	require.Equal(t, "proj-admin", target.Username)
}

// A non-admin caller cannot impersonate a target whose admin-tier authority
// comes from a CUSTOM role (not one of the fixed adminRoleNames) that bundles
// an admin-tier permission — #G05's exact regression for the old role-NAME
// check, which silently skipped the ceiling entirely for any role it didn't
// recognize by name, no matter how privileged its actual permission bundle.
func TestStartImpersonation_RejectsCustomAdminTierRoleTargetForNonAdminCaller(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "helpdesk"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "secops", IsActive: true, AccountState: AccountActive}, nil)
	// Target (id 2) holds a custom "secops" role (id 9) at global scope, bundling
	// system.write — the role has no ADR-084 bypass flag set, so
	// roleSetContainsAdmin(target) would have returned false and the old
	// role-NAME check would have skipped this scope the same way.
	store.On("RoleSetBypassesPermissionChecks", ctx, mock.Anything).Return(false, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{{}}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return([]storage.UserRoleGrant{{RoleID: 9}}, nil)
	store.On("GetUserRoleIDsAt", ctx, uint(1), mock.Anything).Return([]uint{}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), mock.Anything).Return([]uint{}, nil)
	store.On("GetRolePermissions", ctx, uint(9)).Return([]*models.Permission{{Name: "system.write"}}, nil)
	deniedMatcher := deniedEventMatcher(1, 2, "rank ceiling")
	store.On("LogAuditEvent", ctx, mock.MatchedBy(deniedMatcher)).Return(nil)
	_, _, err := c.StartImpersonation(ctx, 1, 2, "")
	if err == nil || !strings.Contains(err.Error(), "which you do not also hold") {
		t.Fatalf("expected a custom-admin-tier-role rejection, got %v", err)
	}
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertCalled(t, "LogAuditEvent", ctx, mock.MatchedBy(deniedMatcher))
}

// #G05 detection_idea: revoke the impersonator's users.impersonate mid-session
// (the admin keeps every OTHER permission — this is deliberately NOT a rank
// demotion, to isolate the missing check) — ReauthorizeImpersonation (the
// function ValidateSessionToken calls on every request against an active
// impersonation session, and StreamAuditLogs' re-auth ticker calls for gRPC)
// must now refuse, so the session is terminated within one re-auth cycle
// rather than remaining valid for the rest of its TTL.
func TestReauthorizeImpersonation_RevokedImpersonatePermission(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin", IsActive: true, AccountState: AccountActive}, nil)
	// Admin (1) no longer holds users.impersonate: RoleSetHasPermission returns
	// false for it, but the admin otherwise still outranks the target (2, no
	// roles at all) — isolates the missing per-permission re-check from the
	// pre-existing rank-ceiling re-check.
	store.On("GetUserRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{5}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{}, nil)
	store.On("RoleSetBypassesPermissionChecks", ctx, []uint{5}).Return(false, nil)
	store.On("RoleSetHasPermission", ctx, []uint{5}, "users.impersonate").Return(false, nil)
	err := c.ReauthorizeImpersonation(ctx, 1, 2)
	if err == nil || !strings.Contains(err.Error(), "impersonation authority has been revoked") {
		t.Fatalf("expected a revoked-impersonate-permission rejection, got %v", err)
	}
}

// The companion positive case: an admin who still holds users.impersonate and
// still outranks the target passes re-authorization.
func TestReauthorizeImpersonation_StillAuthorized(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin", IsActive: true, AccountState: AccountActive}, nil)
	store.On("GetUserRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{5}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{}, nil)
	store.On("RoleSetBypassesPermissionChecks", ctx, []uint{5}).Return(false, nil)
	store.On("RoleSetHasPermission", ctx, []uint{5}, "users.impersonate").Return(true, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return(nil, nil)
	err := c.ReauthorizeImpersonation(ctx, 1, 2)
	require.NoError(t, err)
}

// A suspended/deactivated admin fails re-authorization even if their role
// grants are otherwise untouched (the pre-existing account-state half of
// MT-007, still exercised through the shared ReauthorizeImpersonation path).
func TestReauthorizeImpersonation_SuspendedAdmin(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin", IsActive: false}, nil)
	err := c.ReauthorizeImpersonation(ctx, 1, 2)
	if err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("expected a suspended-admin rejection, got %v", err)
	}
}

func TestEndImpersonation_LogsDurationAndActionCount(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()

	started := c.now().Add(-2 * time.Minute)
	admin := uint(1)
	store.On("GetSession", ctx, "tok").Return(&models.Session{
		ID: 99, UserID: 2, ImpersonatedBy: &admin, ImpersonationStartedAt: &started,
	}, nil)
	store.On("CountImpersonatedActions", uint(2), uint(1), started).Return(int64(3), nil)
	// The owed row's append runs on its own bounded context (audit_owed.go).
	store.On("LogAuditEvent", mock.Anything, mock.MatchedBy(func(e *models.AuditEvent) bool {
		return e.EventType == EventImpersonationEnd && e.Impersonation &&
			strings.Contains(e.Diff, `"action_count":3`) &&
			strings.Contains(e.Diff, `"duration_seconds":120`)
	})).Return(nil)
	store.On("DeleteSession", ctx, uint(99)).Return(nil)
	store.On("CreatePendingAuditEvent", mock.Anything, mock.Anything).Return(nil).Maybe() // #4718: ending an impersonation owes its row

	gotAdminID, err := c.EndImpersonation(ctx, "tok")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAdminID != admin {
		t.Fatalf("expected returned adminID %d, got %d", admin, gotAdminID)
	}
	store.AssertExpectations(t)
}

func TestEndImpersonation_RejectsNonImpersonationSession(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetSession", ctx, "tok").Return(&models.Session{ID: 1, UserID: 2}, nil)

	if _, err := c.EndImpersonation(ctx, "tok"); err == nil {
		t.Fatal("expected an error for a non-impersonation session")
	}
}

// #G60 regression: EndImpersonation must not write the impersonation.end audit
// event before the session row is actually deleted. This fault-injects a
// DeleteSession failure and asserts the function (a) surfaces the error and
// (b) never wrote the misleading "ended" audit event — before the fix, the
// audit write ran first unconditionally, so a failed delete still left an
// audit trail claiming the session had ended.
func TestEndImpersonation_DeleteSessionFails_NoMisleadingAuditEvent(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()

	started := c.now().Add(-2 * time.Minute)
	admin := uint(1)
	store.On("GetSession", ctx, "tok").Return(&models.Session{
		ID: 99, UserID: 2, ImpersonatedBy: &admin, ImpersonationStartedAt: &started,
	}, nil)
	store.On("CountImpersonatedActions", uint(2), uint(1), started).Return(int64(1), nil)
	store.On("DeleteSession", ctx, uint(99)).Return(fmt.Errorf("db unavailable"))

	_, err := c.EndImpersonation(ctx, "tok")
	if err == nil {
		t.Fatal("expected an error when the session delete fails")
	}
	// The impersonation.end event must never have been written: it asserts the
	// session ended, which is false here — the delete failed and the session is
	// still live.
	store.AssertNotCalled(t, "LogAuditEvent", mock.Anything, mock.Anything)
	store.AssertExpectations(t)
}

// AUTH-LANE-FOLDS-1 item 1: a FAULTED read of the impersonating admin is a retry
// answer, never "impersonating account not found". ValidateSessionToken and the
// StreamAuditLogs re-auth ticker both call ReauthorizeImpersonation, so before this
// a transient storage fault on that one GetUser looked like a deleted admin and the
// session was answered 401 (and negative-cached by the middleware) instead of 503.
// It stays fail closed: the call is refused either way.
var errImpersonationStorageDown = errors.New("pq: connection reset by peer")

func stillAuthorizedCeilingMocks(store *MockStorage, ctx context.Context) {
	store.On("GetUserRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{5}, nil)
	store.On("GetUserGroupRoleIDsAt", ctx, uint(1), Scope{}).Return([]uint{}, nil)
	store.On("RoleSetBypassesPermissionChecks", ctx, []uint{5}).Return(false, nil)
	store.On("RoleSetHasPermission", ctx, []uint{5}, "users.impersonate").Return(true, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return([]Scope{}, nil)
	store.On("ListUserRoleGrants", ctx, uint(2)).Return(nil, nil)
}

func TestReauthorizeImpersonation_AdminReadFault_IsUnavailableNotVerdict(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(nil, errImpersonationStorageDown).Once()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin", IsActive: true, AccountState: AccountActive}, nil)
	stillAuthorizedCeilingMocks(store, ctx)

	err := c.ReauthorizeImpersonation(ctx, 1, 2)
	require.Error(t, err, "a faulted admin read must still refuse (fail closed)")
	require.True(t, IsStorageReadUnavailable(err), "want the storage-read-unavailable class, got %v", err)
	require.True(t, IsAuthTransient(err), "the session validators' callers answer 503 only for IsAuthTransient, got %v", err)
	require.NotContains(t, err.Error(), "not found", "a fault must not read as a deleted admin")
	require.NotContains(t, err.Error(), "connection reset", "the driver text stays out of the caller-visible error")

	// The failure is not a verdict: nothing is cached, and the next call once storage
	// is back is answered on the facts.
	_, cached := c.impersonationCeilingCache.Load("1:2")
	require.False(t, cached, "a read fault must not be cached as a ceiling verdict")
	require.NoError(t, c.ReauthorizeImpersonation(ctx, 1, 2))
}

func TestReauthorizeImpersonation_AdminNotFound_StaysRefusal(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(nil, storage.NotFound(storage.ErrUserNotFound, "user not found", nil))

	err := c.ReauthorizeImpersonation(ctx, 1, 2)
	require.Error(t, err)
	require.False(t, IsStorageReadUnavailable(err), "a positive not-found is a verdict, got %v", err)
	require.False(t, IsAuthTransient(err), "a deleted admin is a refusal, not a retry, got %v", err)
	require.Contains(t, err.Error(), "impersonating account not found")
}

// A fault while re-resolving the ceiling is not a verdict either: it must not be
// cached for ceilingCacheTTL as if the admin had been demoted.
func TestReauthorizeImpersonation_CeilingReadFault_NotCached(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin", IsActive: true, AccountState: AccountActive}, nil)
	store.On("GetUserRoleScopes", ctx, uint(2)).Return(nil, errImpersonationStorageDown).Once()
	stillAuthorizedCeilingMocks(store, ctx)

	err := c.ReauthorizeImpersonation(ctx, 1, 2)
	require.Error(t, err, "a faulted ceiling read must refuse (fail closed)")
	require.True(t, IsAuthTransient(err), "a ceiling that could not be resolved is a retry, not a demotion, got %v", err)
	require.NotContains(t, err.Error(), "connection reset")
	_, cached := c.impersonationCeilingCache.Load("1:2")
	require.False(t, cached, "a ceiling read fault must not be cached as a verdict")
	require.NoError(t, c.ReauthorizeImpersonation(ctx, 1, 2))
}

func TestValidateSessionToken_ImpersonatorReadFault_IsAuthTransient(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	admin := uint(1)
	exp := time.Now().Add(time.Hour)
	store.On("GetSession", ctx, "imp-tok").Return(&models.Session{ID: 7, UserID: 2, ImpersonatedBy: &admin, ExpiresAt: &exp}, nil)
	store.On("GetUser", ctx, uint(2)).Return(&models.User{ID: 2, Username: "alice", IsActive: true, AccountState: AccountActive}, nil)
	store.On("GetUser", ctx, uint(1)).Return(nil, errImpersonationStorageDown)

	user, roles, err := c.ValidateSessionToken(ctx, "imp-tok")
	require.Error(t, err)
	require.True(t, IsAuthTransient(err), "the middleware answers 503 (no negative cache) only for IsAuthTransient, got %v", err)
	require.Nil(t, user)
	require.Nil(t, roles)
}

func TestStartImpersonation_AdminReadFault_IsUnavailable(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(nil, errImpersonationStorageDown)
	store.On("LogAuditEvent", ctx, mock.MatchedBy(deniedEventMatcher(1, 2, "lookup failed"))).Return(nil)

	_, _, err := c.StartImpersonation(ctx, 1, 2, "1.2.3.4")
	require.Error(t, err)
	require.True(t, IsStorageReadUnavailable(err), "want the storage-read-unavailable class, got %v", err)
	require.NotContains(t, err.Error(), "not found")
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
	store.AssertExpectations(t)
}

func TestStartImpersonation_TargetReadFault_IsUnavailable(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetUser", ctx, uint(1)).Return(&models.User{ID: 1, Username: "admin"}, nil)
	store.On("GetUser", ctx, uint(2)).Return(nil, errImpersonationStorageDown)
	store.On("LogAuditEvent", ctx, mock.MatchedBy(deniedEventMatcher(1, 2, "lookup failed"))).Return(nil)

	_, _, err := c.StartImpersonation(ctx, 1, 2, "1.2.3.4")
	require.Error(t, err)
	require.True(t, IsStorageReadUnavailable(err), "want the storage-read-unavailable class, got %v", err)
	require.False(t, errors.Is(err, storage.ErrUserNotFound), "a fault is not a missing target")
	require.NotContains(t, err.Error(), "connection reset")
	store.AssertNotCalled(t, "CreateSession", mock.Anything, mock.Anything)
}

func TestEndImpersonation_SessionReadFault_IsUnavailable(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetSession", ctx, "tok").Return(nil, errImpersonationStorageDown)

	_, err := c.EndImpersonation(ctx, "tok")
	require.Error(t, err)
	require.True(t, IsStorageReadUnavailable(err), "want the storage-read-unavailable class, got %v", err)
	require.NotContains(t, err.Error(), "not found")
	store.AssertNotCalled(t, "DeleteSession", mock.Anything, mock.Anything)
	store.AssertNotCalled(t, "LogAuditEvent", mock.Anything, mock.Anything)
}

func TestEndImpersonation_SessionNotFound_StaysRefusal(t *testing.T) {
	t.Parallel()
	store := new(MockStorage)
	c := newImpersonationCore(store)
	ctx := context.Background()
	store.On("GetSession", ctx, "tok").Return(nil, storage.ErrSessionNotFound)

	_, err := c.EndImpersonation(ctx, "tok")
	require.Error(t, err)
	require.False(t, IsStorageReadUnavailable(err), "a positive not-found is a verdict, got %v", err)
	require.Contains(t, err.Error(), "session not found")
}
