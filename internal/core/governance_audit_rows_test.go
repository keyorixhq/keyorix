package core

// governance_audit_rows_test.go — AUDIT-FAILCLOSED-GOVERN-2, the machine trust,
// dynamic secrets, membership/Connect and governance rows of #4718: each change
// and its audit row commit together (withAuditedMutation), or, for a revocation,
// the change commits with a durable record of the row it owes
// (withAuditedOrOwedMutation). Red on main: every one of these committed first
// and wrote its row afterwards through c.storage with the result discarded, so
// the outage leg found the change standing and the call reporting success.
//
// The outage is failAuditTxStorage (secret_mutation_audit_untagged_test.go): it
// refuses one event type on every handle, transaction-scoped ones included.
// failLogAuditEventStorage does not wrap transactions, so it cannot refuse a row
// written inside the change's transaction and would pass the fixed code by
// accident. SQLite always; PostgreSQL with KEYORIX_TEST_PG_DSN.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	localstore "github.com/keyorixhq/keyorix/internal/storage/store"
)

// govWorld is a core over replica A's pool with an event-type audit outage.
type govWorld struct {
	t      *testing.T
	f      *ctaReview
	c      *KeyorixCore
	ctx    context.Context
	outage *auditOutage
}

func newGovWorld(t *testing.T, f *ctaReview) *govWorld {
	t.Helper()
	o := &auditOutage{}
	c := NewKeyorixCore(failAuditTxStorage(localstore.NewLocalStorage(f.dbA), o))
	c.SetAuthEncryptor(f.enc)
	return &govWorld{t: t, f: f, c: c, ctx: context.Background(), outage: o}
}

func (w *govWorld) count(model any, where string, args ...any) int64 {
	w.t.Helper()
	var n int64
	require.NoError(w.t, w.f.dbA.Model(model).Where(where, args...).Count(&n).Error)
	return n
}

func (w *govWorld) rows(eventType string) int64 {
	return w.count(&models.AuditEvent{}, "event_type = ?", eventType)
}

func (w *govWorld) pending(eventType string) int64 {
	return w.count(&models.PendingAuditEvent{}, "event_type = ?", eventType)
}

// govRowKind is one site. setup prepares a fresh target (the outage is not armed)
// and returns the mutation and a check that its change is visible.
type govRowKind struct {
	name      string
	eventType string
	// owed: a revocation. Under the outage the change still commits and reports
	// success, and its row is a pending_audit_events record instead.
	owed  bool
	setup func(w *govWorld, tag string) (mutate func() error, committed func() bool)
}

func runGovRowKinds(t *testing.T, kinds []govRowKind) {
	t.Run("sqlite", func(t *testing.T) { runGovRowKindsOn(t, newGovWorld(t, newCTAReviewSQLite(t)), kinds) })
	t.Run("postgres", func(t *testing.T) { runGovRowKindsOn(t, newGovWorld(t, newCTAReview(t)), kinds) })
}

func runGovRowKindsOn(t *testing.T, w *govWorld, kinds []govRowKind) {
	for _, k := range kinds {
		t.Run(k.name+"/success", func(t *testing.T) {
			mutate, committed := k.setup(w, k.name+"-ok")
			before := w.rows(k.eventType)
			require.NoError(t, mutate())
			require.True(t, committed(), "precondition: %s must have committed", k.name)
			require.EqualValues(t, 1, w.rows(k.eventType)-before,
				"%s committed, so exactly one %s row must exist when the call returns", k.name, k.eventType)
		})
		t.Run(k.name+"/audit-outage", func(t *testing.T) {
			mutate, committed := k.setup(w, k.name+"-down")
			rowsBefore, pendingBefore := w.rows(k.eventType), w.pending(k.eventType)
			w.outage.arm(k.eventType)
			err := mutate()
			fired := w.outage.fired()
			w.outage.arm("")
			require.Positive(t, fired, "%s never appended a %s row", k.name, k.eventType)
			require.Equal(t, rowsBefore, w.rows(k.eventType), "the refused %s row must not exist", k.eventType)
			if k.owed {
				require.NoError(t, err, "%s is a revocation: the audit log never blocks it", k.name)
				require.True(t, committed(), "%s is a revocation: it takes effect although its row was refused", k.name)
				require.EqualValues(t, 1, w.pending(k.eventType)-pendingBefore,
					"the refused %s row must be owed: a pending_audit_events record committed with the change", k.eventType)
				return
			}
			require.ErrorIs(t, err, ErrMutationAuditUnavailable,
				"%s whose %s row was refused must not report success", k.name, k.eventType)
			require.False(t, committed(), "%s committed although its %s row could not be written", k.name, k.eventType)
		})
	}
	v, err := w.c.Storage().VerifyAuditChain(context.Background(), nil)
	require.NoError(t, err)
	require.True(t, v.Valid, "the audit chain must verify after every success and every refused attempt: %s", v.Reason)
}

// machine creates a machine identity in the fixture project.
func (w *govWorld) machine(tag string) *models.MachineIdentity {
	w.t.Helper()
	m, err := w.c.CreateMachineIdentity(w.ctx, w.f.projectID, "gov-"+tag, MachineTypeK8s, "", "", w.f.adminID, 0)
	require.NoError(w.t, err)
	return m
}

func TestMachineTrustAuditRows_ChangeCommitsWithItsRowOrIsOwed(t *testing.T) {
	runGovRowKinds(t, machineTrustRowKinds())
}

func machineTrustRowKinds() []govRowKind {
	const issuer = "https://issuer.example"
	bindings := func(w *govWorld, machineID uint) int64 {
		return w.count(&models.MachineIdentityOIDCBinding{}, "machine_identity_id = ?", machineID)
	}
	return []govRowKind{
		{
			name: "oidc-bind", eventType: "machine_identity.oidc_bound",
			setup: func(w *govWorld, tag string) (func() error, func() bool) {
				m := w.machine(tag)
				return func() error {
						_, err := w.c.CreateOIDCBinding(w.ctx, w.f.projectID, m.ID, issuer, "sub-"+tag, w.f.adminID)
						return err
					},
					func() bool { return bindings(w, m.ID) == 1 }
			},
		},
		{
			name: "oidc-unbind", eventType: "machine_identity.oidc_unbound", owed: true,
			setup: func(w *govWorld, tag string) (func() error, func() bool) {
				m := w.machine(tag)
				b, err := w.c.CreateOIDCBinding(w.ctx, w.f.projectID, m.ID, issuer, "sub-"+tag, w.f.adminID)
				require.NoError(w.t, err)
				return func() error { return w.c.DeleteOIDCBinding(w.ctx, w.f.projectID, m.ID, b.ID, w.f.adminID) },
					func() bool { return bindings(w, m.ID) == 0 }
			},
		},
		{
			name: "token-classify-by-id", eventType: "machine_identity.token_classified",
			setup: func(w *govWorld, tag string) (func() error, func() bool) {
				m := w.machine(tag)
				res, err := w.c.IssueMachineToken(w.ctx, w.f.projectID, m.ID, w.f.adminID, IssueMachineTokenParams{Name: tag})
				require.NoError(w.t, err)
				id := res.Credential.ID
				return func() error { return w.c.ClassifyMachineTokenByID(w.ctx, id, ClassificationRestricted) },
					func() bool {
						return w.count(&models.MachineIdentityCredential{}, "id = ? AND classification = ?", id, ClassificationRestricted) == 1
					}
			},
		},
		{
			name: "migrate-user-suspend-source", eventType: "machine_identity.migrated_from_user",
			setup: migrateUserKind(true),
		},
		{
			name: "migrate-user-keep-source", eventType: "machine_identity.migrated_from_user",
			setup: migrateUserKind(false),
		},
	}
}

// migrateUserKind migrates a fresh user. committed is "any part of the migration
// is visible": a refused row must leave neither the identity nor, when the source
// is suspended, the suspension behind.
func migrateUserKind(suspend bool) func(w *govWorld, tag string) (func() error, func() bool) {
	return func(w *govWorld, tag string) (func() error, func() bool) {
		u := w.f.user("mig-"+tag, "")
		name := "mig-" + tag + "-machine"
		return func() error {
				_, err := w.c.MigrateUserToMachine(w.ctx, u.Username, w.f.projectID, "", name, w.f.adminID, 0, suspend)
				return err
			},
			func() bool {
				identity := w.count(&models.MachineIdentity{}, "name = ?", name) == 1
				suspended := w.count(&models.User{}, "id = ? AND account_state = ?", u.ID, AccountSuspended) == 1
				return identity || suspended
			}
	}
}
