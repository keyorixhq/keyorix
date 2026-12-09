package core

// empty_means_open_create_paths_guard_test.go — AUDIT-CONNECT-FAILCLOSED-1, the
// family check behind #5067.
//
// An "empty means open" set is a persisted set whose ABSENCE leaves something open
// to every principal: a connector with no ref-grants may be read by every owner, a
// secret with no access schedule at any time, a deployment with no SoD policy or no
// legal hold refuses no grant and no purge. Adding the first entry is where the
// audit mode is easy to get wrong:
//
//   - the first entry only narrows (nobody gains anything): it is a revocation and
//     its row is owed (withAuditedOrOwedMutation, INV-CORE-revocation-audit-owed);
//   - the first entry narrows for some and widens for others (the Connect case: it
//     scopes the connector for its owners but opens ADR-082 delegation to
//     non-owners, #5067): it fails closed (withAuditedMutation).
//
// TestEmptyMeansOpenCreatePaths_DeclaredModeHolds checks three things:
//
//  1. tables: every model in models.AllTestModels is classified, either as an
//     empty-means-open set in emptyMeansOpenSets or in notEmptyMeansOpen with the
//     reason it is not one. A new table fails until someone answers the question.
//  2. readers: every `if len(x) == 0 { return true ... }` in the internal/core
//     family (srcpath.CoreFamilyGoFiles) sits in a function named in
//     emptyMeansOpenReaders. This is the one syntactic shape of "empty = allowed"
//     the scan recognises; others (a nil row read as "no restriction", as
//     checkSecretAccessScheduleWith does, or a `len(x) > 0 &&` guard) are caught
//     only by the table classification in 1.
//  3. modes: each set's create path, run during an audit outage on SQLite (and
//     PostgreSQL with KEYORIX_TEST_PG_DSN), behaves as its declared mode: the first
//     entry commits with its row owed, or is refused and leaves nothing behind; a
//     later entry (or a replacement) of a set whose first entry is owed fails
//     closed. Removing the LAST entry reopens the set to everyone, so each set's
//     remove-to-empty path fails closed whatever its create mode (the schedule
//     delete was fail-open, REVIEW-5207-DEEP-1 MEDIUM-1).
//
// Not covered: config-only lists (membership.domain_allowlist, connect and
// auto_rotation allowed_refs) have no runtime create path; a restriction embedded
// in a credential at mint (PAT scopes and CIDRs, machine-token CIDRs) is part of the
// credential create, which fails closed (INV-CORE-security-mutation-audit-same-tx).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/guardrules"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

// emptyOpenMode is the audit mode of a set's create path.
type emptyOpenMode string

const (
	// emptyOpenFailClosed: every create fails closed, the first one too.
	emptyOpenFailClosed emptyOpenMode = "fail-closed"
	// emptyOpenFirstOwed: the first entry only narrows and is owed; a later entry
	// (or a replacement) fails closed.
	emptyOpenFirstOwed emptyOpenMode = "first-owed"
)

// emptyMeansOpenSet is one empty-means-open set and its create path.
type emptyMeansOpenSet struct {
	model     string // models type name
	create    string // the core create path
	mode      emptyOpenMode
	why       string
	eventType string
	// first adds the set's first entry (the set is empty before); later adds an
	// entry to a non-empty set, nil when the set holds one entry at most and its
	// create cannot run twice (a second legal hold is refused, not added).
	first, later func(w *govWorld, tag string) govTarget
	// remove deletes the set's last entry (the set is empty after): it reopens the
	// set to everyone and always fails closed. removeEvent is its audit event.
	remove      func(w *govWorld, tag string) govTarget
	removeEvent string
}

var emptyMeansOpenSets = []emptyMeansOpenSet{
	{
		model: "ConnectRefGrant", create: "CreateConnectRefGrant", mode: emptyOpenFailClosed, eventType: EventConnectRefGrantCreate,
		why:   "the first grant scopes the connector for its owners but opens ADR-082 delegation to every non-owning holder of the role (#5067)",
		first: connectGrantTarget(false), later: connectGrantTarget(true),
		remove: connectGrantRemoveLast, removeEvent: EventConnectRefGrantDelete,
	},
	{
		model: "SecretAccessSchedule", create: "SetSecretSchedule", mode: emptyOpenFirstOwed, eventType: "secret.schedule_set",
		why:   "no schedule = readable at any time; the first schedule only narrows, a replacement may widen the window",
		first: scheduleSetTarget(false), later: scheduleSetTarget(true),
		remove: scheduleDeleteTarget, removeEvent: scheduleDeletedEvent,
	},
	{
		model: "SoDPolicy", create: "CreateSoDPolicy", mode: emptyOpenFailClosed, eventType: EventSoDPolicyCreated,
		why: "a policy only refuses future grants (narrows), but INV-CORE-security-mutation-audit-same-tx lists SoD policy create " +
			"as a fail-closed preventive-control change; ask audit-connect-failclosed-1-sod-create-mode",
		first: sodPolicyTarget(false), later: sodPolicyTarget(true),
		remove: sodPolicyRemoveLast, removeEvent: EventSoDPolicyDeleted,
	},
	{
		model: "LegalHold", create: "PlaceLegalHold", mode: emptyOpenFirstOwed, eventType: EventLegalHoldPlaced,
		why: "a hold only refuses purges and deletes (narrows) and must be placeable while the audit log is down, since the " +
			"audit-log purge commits without its own row; owed per ask audit-outage-policy-1-legal-hold-place (a), " +
			"INV-CORE-revocation-audit-owed (AUDIT-OUTAGE-LEGALHOLD-1)",
		first:  legalHoldTarget,
		remove: legalHoldLift, removeEvent: EventLegalHoldLifted,
	},
}

// Reasons a table is not an empty-means-open set.
const (
	whyAdditive   = "additive: a row grants or links something; no rows grant nothing"
	whyCredential = "a credential, session or challenge: a row authenticates; none authenticates nobody"
	whyRecord     = "a record, log, snapshot or queue: it restricts no one"
	whyObject     = "an object or its own state, not a set gating access to something else"
	whyLegacy     = "no runtime create path: no core or storage-interface write exists for this table"
)

var notEmptyMeansOpen = map[string]string{
	"SecretNode": whyObject, "SecretVersion": whyObject, "User": whyObject, "Role": whyObject, "Group": whyObject,
	"Project": whyObject, "Environment": whyObject, "Tag": whyObject, "SecretTag": whyObject, "SecretDependency": whyObject,
	"DynamicSecretConfig": whyObject, "MachineIdentity": whyObject, "SecretTemplate": whyObject,
	"RotationPolicy": whyObject, "AnomalyConfigRecord": whyObject, "RejectionReasonTemplate": whyObject,
	"SystemMetadata": whyObject, "SchedulerLockLease": whyObject, "ConnectorProjectBinding": whyObject + " (pinned at boot)",
	"AccessReviewCampaign": whyObject, "AccessReviewItem": whyObject, "SecretVersionComment": whyObject,
	"UserRole": whyAdditive, "UserGroup": whyAdditive, "GroupRole": whyAdditive, "RolePermission": whyAdditive,
	"Permission": whyAdditive, "ShareRecord": whyAdditive, "SecretACL": whyAdditive + " (ACLs add to project RBAC, secret_acl.go)",
	"MachineIdentityRole": whyAdditive, "MachineIdentityOIDCBinding": whyAdditive, "ProjectMembership": whyAdditive,
	"ProjectInvitation": whyAdditive, "AccessRequest": whyAdditive, "AccessRequestApproval": whyAdditive,
	"BreakGlassActivation": whyAdditive, "RiskException": whyAdditive, "ExternalIdentity": whyAdditive,
	"NotificationChannel":   whyAdditive + " (a destination; Events is not consulted on delivery)",
	"AlertEscalationPolicy": whyAdditive + " (empty ChannelIDs = deliver nowhere)",
	"Session":               whyCredential, "PersonalAccessToken": whyCredential, "SetupToken": whyCredential, "MFASecret": whyCredential,
	"MFARecoveryCode": whyCredential, "MFAChallenge": whyCredential, "MFAStepupToken": whyCredential, "MFAStepUpGrant": whyCredential,
	"WebAuthnCredential": whyCredential, "WebAuthnSession": whyCredential, "MachineIdentityCredential": whyCredential,
	"DynamicSecretLease": whyCredential, "SSOLoginState": whyCredential, "PasswordReset": whyCredential,
	"PasswordHistory": whyRecord, "RecoveryKeyRecord": whyCredential,
	"AuditEvent": whyRecord, "PendingAuditEvent": whyRecord, "AuditCheckpoint": whyRecord, "LoginAttempt": whyRecord,
	"Notification": whyRecord, "AnomalyAlert": whyRecord, "StatsSnapshot": whyRecord, "DeploymentStatsSnapshot": whyRecord,
	"CompliancePostureSnapshot": whyRecord, "HygieneTrendSnapshot": whyRecord, "SecretAccessLog": whyRecord,
	"SecretMetadataHistory": whyRecord, "APICallLog": whyRecord,
	"APIClient": whyLegacy, "APIToken": whyLegacy, "RateLimit": whyLegacy, "GRPCService": whyLegacy,
	"IdentityProvider": whyLegacy, "Setting": whyLegacy,
}

// emptyMeansOpenReaders: every function with an `if len(x) == 0 { return true`
// decision, and what its set is.
var emptyMeansOpenReaders = map[string]string{
	"connectRefAllowed":     "ConnectRefGrant (emptyMeansOpenSets)",
	"domainAllowed":         "config only: membership.domain_allowlist, no runtime create path",
	"PATRestriction.Allows": "credential-embedded: a PAT's scopes are fixed at mint (fail-closed credential create)",
}

func TestEmptyMeansOpenCreatePaths_DeclaredModeHolds(t *testing.T) {
	g := guardrules.Rollout(t)

	t.Run("tables", func(t *testing.T) {
		declared := map[string]bool{}
		for _, s := range emptyMeansOpenSets {
			if _, dup := notEmptyMeansOpen[s.model]; dup {
				g.Errorf("%s is both an empty-means-open set and in notEmptyMeansOpen", s.model)
			}
			declared[s.model] = true
		}
		live := map[string]bool{}
		for _, m := range models.AllTestModels() {
			name := reflect.TypeOf(m).Elem().Name()
			live[name] = true
			if !declared[name] && notEmptyMeansOpen[name] == "" {
				g.Errorf("model %s is not classified: if its absence leaves something open to everyone, add it to emptyMeansOpenSets "+
					"with its create path and mode (first entry only narrows: first-owed; narrows for some and widens for others: "+
					"fail-closed); otherwise add it to notEmptyMeansOpen with the reason", name)
			}
		}
		for name := range declared {
			if !live[name] {
				g.Errorf("emptyMeansOpenSets names %s, which is not in models.AllTestModels", name)
			}
		}
		for name := range notEmptyMeansOpen {
			if !live[name] {
				g.Errorf("notEmptyMeansOpen names %s, which is not in models.AllTestModels: remove the stale row", name)
			}
		}
	})

	t.Run("readers", func(t *testing.T) {
		files, err := srcpath.CoreFamilyGoFiles()
		require.NoError(t, err)
		found := map[string]bool{}
		fset := token.NewFileSet()
		for _, path := range files {
			f, err := parser.ParseFile(fset, path, nil, 0)
			require.NoError(t, err)
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if is, ok := n.(*ast.IfStmt); ok && isLenZero(is.Cond) && returnsTrueFirst(is.Body) {
						name := funcDeclName(fd)
						found[name] = true
						if emptyMeansOpenReaders[name] == "" {
							g.Errorf("%s: %s allows on an empty set (`if len(x) == 0 { return true`): classify it in emptyMeansOpenReaders "+
								"and, if a runtime create path fills that set, add the set to emptyMeansOpenSets with its mode",
								fset.Position(is.Pos()), name)
						}
					}
					return true
				})
			}
		}
		require.NotEmpty(t, found, "the scan found no reader at all: it is broken (connectRefAllowed has one)")
		for name := range emptyMeansOpenReaders {
			if !found[name] {
				g.Errorf("emptyMeansOpenReaders names %s, which no longer has an `if len(x) == 0 { return true` decision: remove the stale row", name)
			}
		}
	})

	t.Run("modes", func(t *testing.T) {
		var kinds []govRowKind
		for _, s := range emptyMeansOpenSets {
			kinds = append(kinds, govRowKind{name: s.model + "/first", eventType: s.eventType, owed: s.mode == emptyOpenFirstOwed, setup: s.first})
			if s.later != nil {
				kinds = append(kinds, govRowKind{name: s.model + "/later", eventType: s.eventType, setup: s.later})
			}
			if s.remove == nil || s.removeEvent == "" {
				g.Errorf("%s declares no remove-to-empty path: removing its last entry reopens the set to everyone, "+
					"so name the core delete and its event and keep it fail closed", s.model)
				continue
			}
			kinds = append(kinds, govRowKind{name: s.model + "/remove", eventType: s.removeEvent, setup: s.remove})
		}
		runGovRowKinds(t, kinds)
	})
}

func isLenZero(e ast.Expr) bool {
	b, ok := e.(*ast.BinaryExpr)
	if !ok || b.Op != token.EQL {
		return false
	}
	call, ok := b.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	fn, ok := call.Fun.(*ast.Ident)
	lit, okLit := b.Y.(*ast.BasicLit)
	return ok && fn.Name == "len" && okLit && lit.Value == "0"
}

func returnsTrueFirst(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	r, ok := body.List[0].(*ast.ReturnStmt)
	if !ok || len(r.Results) == 0 {
		return false
	}
	id, ok := r.Results[0].(*ast.Ident)
	return ok && id.Name == "true"
}

// funcDeclName is Name, or Recv.Name for a method.
func funcDeclName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok && id.Name != "KeyorixCore" {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// connectGrantTarget adds a ref-grant on the world's "gov" connector, after
// emptying it (first) or after seeding one other grant (later).
func connectGrantTarget(nonEmpty bool) func(w *govWorld, tag string) govTarget {
	return func(w *govWorld, tag string) govTarget {
		w.connectWorld()
		require.NoError(w.t, w.f.dbA.Where("connector = ?", "gov").Delete(&models.ConnectRefGrant{}).Error)
		if nonEmpty {
			require.NoError(w.t, w.f.dbA.Create(&models.ConnectRefGrant{RoleID: w.viewerRoleID(), Connector: "gov", RefPrefix: "seed-" + tag + "/"}).Error)
		}
		prefix := tag + "/"
		return govTarget{
			mutate: func() error {
				_, err := w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, w.viewerRoleID(), "gov", prefix, nil)
				return err
			},
			committed: func() bool {
				return w.count(&models.ConnectRefGrant{}, "connector = ? AND ref_prefix = ?", "gov", prefix) == 1
			},
		}
	}
}

// sodPolicyTarget defines a SoD policy, after deleting every policy (first) or
// after seeding one other (later).
func sodPolicyTarget(nonEmpty bool) func(w *govWorld, tag string) govTarget {
	return func(w *govWorld, tag string) govTarget {
		require.NoError(w.t, w.f.dbA.Where("1 = 1").Delete(&models.SoDPolicy{}).Error)
		if nonEmpty {
			require.NoError(w.t, w.f.dbA.Create(&models.SoDPolicy{Name: "seed-" + tag, PermissionA: "secrets.read", PermissionB: "secrets.seed",
				CreatedBy: w.f.adminID, CreatedAt: w.c.now()}).Error)
		}
		name := "emptyopen-" + tag
		return govTarget{
			mutate: func() error {
				_, err := w.c.CreateSoDPolicy(w.ctx, w.f.adminID, name, "", "secrets.read", "secrets."+tag)
				return err
			},
			committed: func() bool { return w.count(&models.SoDPolicy{}, "name = ?", name) == 1 },
		}
	}
}

// legalHoldTarget places the deployment's legal hold after releasing any active
// one, so every leg starts with no hold in effect.
func legalHoldTarget(w *govWorld, tag string) govTarget {
	require.NoError(w.t, w.f.dbA.Model(&models.LegalHold{}).Where("released = ?", false).Update("released", true).Error)
	reason := "emptyopen " + tag
	return govTarget{
		mutate: func() error {
			_, err := w.c.PlaceLegalHold(w.ctx, w.f.adminID, reason)
			return err
		},
		committed: func() bool {
			return w.count(&models.LegalHold{}, "reason = ? AND released = ?", reason, false) == 1
		},
	}
}

// connectGrantRemoveLast deletes the only ref-grant of the world's "gov"
// connector, which leaves it readable by every owner.
func connectGrantRemoveLast(w *govWorld, tag string) govTarget {
	w.connectWorld()
	require.NoError(w.t, w.f.dbA.Where("connector = ?", "gov").Delete(&models.ConnectRefGrant{}).Error)
	g := &models.ConnectRefGrant{RoleID: w.viewerRoleID(), Connector: "gov", RefPrefix: "last-" + tag + "/"}
	require.NoError(w.t, w.f.dbA.Create(g).Error)
	return govTarget{
		mutate:    func() error { return w.c.DeleteConnectRefGrant(w.ctx, w.f.adminID, g.ID) },
		committed: func() bool { return w.count(&models.ConnectRefGrant{}, "id = ?", g.ID) == 0 },
	}
}

// sodPolicyRemoveLast deletes the deployment's only SoD policy.
func sodPolicyRemoveLast(w *govWorld, tag string) govTarget {
	require.NoError(w.t, w.f.dbA.Where("1 = 1").Delete(&models.SoDPolicy{}).Error)
	p := &models.SoDPolicy{Name: "last-" + tag, PermissionA: "secrets.read", PermissionB: "secrets." + tag,
		CreatedBy: w.f.adminID, CreatedAt: w.c.now()}
	require.NoError(w.t, w.f.dbA.Create(p).Error)
	return govTarget{
		mutate:    func() error { return w.c.DeleteSoDPolicy(w.ctx, w.f.adminID, p.ID) },
		committed: func() bool { return w.count(&models.SoDPolicy{}, "id = ?", p.ID) == 0 },
	}
}

// legalHoldLift lifts the deployment's only legal hold, placed by the fixture
// admin after releasing any active one.
func legalHoldLift(w *govWorld, tag string) govTarget {
	require.NoError(w.t, w.f.dbA.Model(&models.LegalHold{}).Where("released = ?", false).Update("released", true).Error)
	h := &models.LegalHold{Reason: "last " + tag, PlacedBy: w.f.adminID, PlacedAt: w.c.now()}
	require.NoError(w.t, w.f.dbA.Create(h).Error)
	return govTarget{
		mutate:    func() error { return w.c.LiftLegalHold(w.ctx, w.f.adminID, "lift "+tag) },
		committed: func() bool { return w.count(&models.LegalHold{}, "id = ? AND released = ?", h.ID, true) == 1 },
	}
}
