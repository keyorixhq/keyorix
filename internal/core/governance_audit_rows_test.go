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
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/dynamic/dynamictest"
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
	fake   *dynamictest.FakeEngine
}

func newGovWorld(t *testing.T, f *ctaReview) *govWorld {
	t.Helper()
	o := &auditOutage{}
	c := NewKeyorixCore(failAuditTxStorage(localstore.NewLocalStorage(f.dbA), o))
	c.SetAuthEncryptor(f.enc)
	// A backend with DB-level expiry, like newDynamicTestCore's: issuing and
	// renewing do not need the sweeper.
	fake := &dynamictest.FakeEngine{NativeExpiry: true}
	c.SetDynamicEngineFactory(func(string) (dynamic.CredentialEngine, error) { return fake, nil })
	return &govWorld{t: t, f: f, c: c, ctx: context.Background(), outage: o, fake: fake}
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

// govTarget is one prepared site: the mutation, a check that its change is
// visible, and an optional extra check after the outage leg.
type govTarget struct {
	mutate      func() error
	committed   func() bool
	afterOutage func()
}

// govRowKind is one site. setup prepares a fresh target (the outage is not armed).
type govRowKind struct {
	name      string
	eventType string
	// owed: a revocation. Under the outage the change still commits and reports
	// success, and its row is a pending_audit_events record instead.
	owed  bool
	setup func(w *govWorld, tag string) govTarget
}

func runGovRowKinds(t *testing.T, kinds []govRowKind) {
	t.Run("sqlite", func(t *testing.T) { runGovRowKindsOn(t, newGovWorld(t, newCTAReviewSQLite(t)), kinds) })
	t.Run("postgres", func(t *testing.T) { runGovRowKindsOn(t, newGovWorld(t, newCTAReview(t)), kinds) })
}

func runGovRowKindsOn(t *testing.T, w *govWorld, kinds []govRowKind) {
	for _, k := range kinds {
		t.Run(k.name+"/success", func(t *testing.T) {
			tg := k.setup(w, k.name+"-ok")
			before := w.rows(k.eventType)
			require.NoError(t, tg.mutate())
			require.True(t, tg.committed(), "precondition: %s must have committed", k.name)
			require.EqualValues(t, 1, w.rows(k.eventType)-before,
				"%s committed, so exactly one %s row must exist when the call returns", k.name, k.eventType)
		})
		t.Run(k.name+"/audit-outage", func(t *testing.T) {
			tg := k.setup(w, k.name+"-down")
			rowsBefore, pendingBefore := w.rows(k.eventType), w.pending(k.eventType)
			w.outage.arm(k.eventType)
			err := tg.mutate()
			fired := w.outage.fired()
			w.outage.arm("")
			require.Positive(t, fired, "%s never appended a %s row", k.name, k.eventType)
			require.Equal(t, rowsBefore, w.rows(k.eventType), "the refused %s row must not exist", k.eventType)
			if k.owed {
				require.NoError(t, err, "%s is a revocation: the audit log never blocks it", k.name)
				require.True(t, tg.committed(), "%s is a revocation: it takes effect although its row was refused", k.name)
				require.EqualValues(t, 1, w.pending(k.eventType)-pendingBefore,
					"the refused %s row must be owed: a pending_audit_events record committed with the change", k.eventType)
			} else {
				require.ErrorIs(t, err, ErrMutationAuditUnavailable,
					"%s whose %s row was refused must not report success", k.name, k.eventType)
				require.False(t, tg.committed(), "%s committed although its %s row could not be written", k.name, k.eventType)
			}
			if tg.afterOutage != nil {
				tg.afterOutage()
			}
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
			setup: func(w *govWorld, tag string) govTarget {
				m := w.machine(tag)
				return govTarget{
					mutate: func() error {
						_, err := w.c.CreateOIDCBinding(w.ctx, w.f.projectID, m.ID, issuer, "sub-"+tag, w.f.adminID)
						return err
					},
					committed: func() bool { return bindings(w, m.ID) == 1 },
				}
			},
		},
		{
			name: "oidc-unbind", eventType: "machine_identity.oidc_unbound", owed: true,
			setup: func(w *govWorld, tag string) govTarget {
				m := w.machine(tag)
				b, err := w.c.CreateOIDCBinding(w.ctx, w.f.projectID, m.ID, issuer, "sub-"+tag, w.f.adminID)
				require.NoError(w.t, err)
				return govTarget{
					mutate:    func() error { return w.c.DeleteOIDCBinding(w.ctx, w.f.projectID, m.ID, b.ID, w.f.adminID) },
					committed: func() bool { return bindings(w, m.ID) == 0 },
				}
			},
		},
		{
			name: "token-classify-by-id", eventType: "machine_identity.token_classified",
			setup: func(w *govWorld, tag string) govTarget {
				m := w.machine(tag)
				res, err := w.c.IssueMachineToken(w.ctx, w.f.projectID, m.ID, w.f.adminID, IssueMachineTokenParams{Name: tag})
				require.NoError(w.t, err)
				id := res.Credential.ID
				return govTarget{
					mutate: func() error { return w.c.ClassifyMachineTokenByID(w.ctx, id, ClassificationRestricted) },
					committed: func() bool {
						return w.count(&models.MachineIdentityCredential{}, "id = ? AND classification = ?", id, ClassificationRestricted) == 1
					},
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
func migrateUserKind(suspend bool) func(w *govWorld, tag string) govTarget {
	return func(w *govWorld, tag string) govTarget {
		u := w.f.user("mig-"+tag, "")
		name := "mig-" + tag + "-machine"
		return govTarget{
			mutate: func() error {
				_, err := w.c.MigrateUserToMachine(w.ctx, u.Username, w.f.projectID, "", name, w.f.adminID, 0, suspend)
				return err
			},
			committed: func() bool {
				identity := w.count(&models.MachineIdentity{}, "name = ?", name) == 1
				suspended := w.count(&models.User{}, "id = ? AND account_state = ?", u.ID, AccountSuspended) == 1
				return identity || suspended
			},
		}
	}
}

// --- item 2: dynamic secrets ---

func TestDynamicSecretAuditRows_ChangeCommitsWithItsRowOrIsOwed(t *testing.T) {
	runGovRowKinds(t, dynamicSecretRowKinds())
}

// dynConfig creates a dynamic-secret config over the world's fake engine.
func (w *govWorld) dynConfig(tag string) *models.DynamicSecretConfig {
	w.t.Helper()
	cfg, err := w.c.CreateDynamicSecretConfig(w.ctx, w.dynConfigRequest(tag))
	require.NoError(w.t, err)
	return cfg
}

func (w *govWorld) dynConfigRequest(tag string) *CreateDynamicSecretConfigRequest {
	return &CreateDynamicSecretConfigRequest{
		Name: "dyn-" + tag, ProjectID: w.f.projectID, EnvironmentID: w.f.envID, BackendType: "postgres",
		AdminDSN: adminDSNPlain, DefaultTTLSeconds: 3600, CreatedBy: "admin", ActorID: w.f.adminID,
	}
}

func (w *govWorld) dynDisabled(id uint) bool {
	w.t.Helper()
	var cfg models.DynamicSecretConfig
	require.NoError(w.t, w.f.dbA.First(&cfg, id).Error)
	return cfg.Disabled
}

func dynamicSecretRowKinds() []govRowKind {
	setEnabled := func(enabled bool) func(w *govWorld, tag string) govTarget {
		return func(w *govWorld, tag string) govTarget {
			cfg := w.dynConfig(tag)
			if enabled {
				_, err := w.c.SetDynamicSecretConfigEnabled(w.ctx, w.f.adminID, cfg.ID, false)
				require.NoError(w.t, err)
			}
			return govTarget{
				mutate: func() error {
					_, err := w.c.SetDynamicSecretConfigEnabled(w.ctx, w.f.adminID, cfg.ID, enabled)
					return err
				},
				committed: func() bool { return w.dynDisabled(cfg.ID) != enabled },
			}
		}
	}
	return []govRowKind{
		{
			name: "config-create", eventType: "dynamic_secret.config_created",
			setup: func(w *govWorld, tag string) govTarget {
				return govTarget{
					mutate: func() error {
						_, err := w.c.CreateDynamicSecretConfig(w.ctx, w.dynConfigRequest(tag))
						return err
					},
					committed: func() bool { return w.count(&models.DynamicSecretConfig{}, "name = ?", "dyn-"+tag) == 1 },
				}
			},
		},
		{
			name: "config-classify", eventType: "dynamic_secret.config_classified",
			setup: func(w *govWorld, tag string) govTarget {
				cfg := w.dynConfig(tag)
				return govTarget{
					mutate: func() error {
						_, err := w.c.ClassifyDynamicSecretConfig(w.ctx, w.f.adminID, cfg.ID, ClassificationRestricted)
						return err
					},
					committed: func() bool {
						return w.count(&models.DynamicSecretConfig{}, "id = ? AND classification = ?", cfg.ID, ClassificationRestricted) == 1
					},
				}
			},
		},
		{name: "config-enable", eventType: "dynamic_secret.config_enabled", setup: setEnabled(true)},
		{name: "config-disable", eventType: "dynamic_secret.config_disabled", owed: true, setup: setEnabled(false)},
		{
			name: "lease-renew", eventType: "dynamic_lease.renewed",
			setup: func(w *govWorld, tag string) govTarget {
				cfg := w.dynConfig(tag)
				issued, err := w.c.IssueLease(w.ctx, cfg.ID, 60, w.f.adminID)
				require.NoError(w.t, err)
				var lease models.DynamicSecretLease
				require.NoError(w.t, w.f.dbA.Where("lease_id = ?", issued.LeaseID).First(&lease).Error)
				renewedOnTarget := func() int {
					n := 0
					for _, r := range w.fake.Renewed {
						if r == lease.RoleName {
							n++
						}
					}
					return n
				}
				return govTarget{
					mutate: func() error {
						_, err := w.c.RenewLease(w.ctx, issued.LeaseID, 3600, w.f.adminID)
						return err
					},
					committed: func() bool {
						var cur models.DynamicSecretLease
						require.NoError(w.t, w.f.dbA.Where("lease_id = ?", issued.LeaseID).First(&cur).Error)
						return cur.ExpiresAt.After(lease.ExpiresAt)
					},
					afterOutage: func() {
						require.Equal(w.t, 2, renewedOnTarget(),
							"a renewal refused by the audit log must put the target back to the expiry on record (renew, then renew back)")
					},
				}
			},
		},
	}
}

// --- item 3: membership and Connect ---

func TestMembershipConnectAuditRows_ChangeCommitsWithItsRowOrIsOwed(t *testing.T) {
	runGovRowKinds(t, membershipConnectRowKinds())
}

// membershipIn invites a fresh user under the allowlist mode (state invited) and
// walks it to state.
func (w *govWorld) membershipIn(tag, state string) *models.ProjectMembership {
	w.t.Helper()
	w.c.SetMembershipValidationMode(ValidationModeAllowlist)
	u := w.f.user("mem-"+tag, "")
	m, err := w.c.InviteMember(w.ctx, w.f.projectID, u.ID, "project_viewer", w.f.adminID, 0, false)
	require.NoError(w.t, err)
	for _, next := range []string{MembershipIdentityVerified, MembershipProvisioned, MembershipActive} {
		if m.State == state {
			break
		}
		m, err = w.c.TransitionMembership(w.ctx, w.f.projectID, m.ID, next, w.f.adminID, false)
		require.NoError(w.t, err)
	}
	require.Equal(w.t, state, m.State)
	return m
}

func (w *govWorld) membershipState(id uint) string {
	w.t.Helper()
	var m models.ProjectMembership
	require.NoError(w.t, w.f.dbA.First(&m, id).Error)
	return m.State
}

// connectWorld gives the world one project-scoped connector.
func (w *govWorld) connectWorld() {
	w.c.SetConnectManager(connect.NewManager([]connect.Connector{fakeConnector{name: "gov", val: "v"}}))
	w.c.SetConnectOwnership(map[string]ConnectOwnership{"gov": {Scope: "project", ProjectID: w.f.projectID}})
}

func (w *govWorld) viewerRoleID() uint {
	w.t.Helper()
	r, err := w.c.Storage().GetRoleByName(w.ctx, "project_viewer")
	require.NoError(w.t, err)
	return r.ID
}

func membershipConnectRowKinds() []govRowKind {
	transition := func(from, to string) func(w *govWorld, tag string) govTarget {
		return func(w *govWorld, tag string) govTarget {
			m := w.membershipIn(tag, from)
			return govTarget{
				mutate: func() error {
					_, err := w.c.TransitionMembership(w.ctx, w.f.projectID, m.ID, to, w.f.adminID, false)
					return err
				},
				committed: func() bool { return w.membershipState(m.ID) == to },
			}
		}
	}
	grants := func(w *govWorld, prefix string) int64 {
		return w.count(&models.ConnectRefGrant{}, "connector = ? AND ref_prefix = ?", "gov", prefix)
	}
	// refGrant creates a grant on the gov connector, plus another one when
	// keepAnother, so deleting the first one is a revocation, not an unscoping.
	refGrant := func(w *govWorld, tag string, keepAnother bool) uint {
		w.connectWorld()
		g, err := w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, w.viewerRoleID(), "gov", "del-"+tag, nil)
		require.NoError(w.t, err)
		if keepAnother {
			_, err := w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, w.viewerRoleID(), "gov", "keep-"+tag, nil)
			require.NoError(w.t, err)
		}
		return g.ID
	}
	return []govRowKind{
		{
			name: "invite-open-mode", eventType: "membership.invited",
			setup: func(w *govWorld, tag string) govTarget {
				u := w.f.user("mem-"+tag, "")
				return govTarget{
					mutate: func() error {
						w.c.SetMembershipValidationMode(ValidationModeOpen)
						defer w.c.SetMembershipValidationMode(ValidationModeAllowlist)
						_, err := w.c.InviteMember(w.ctx, w.f.projectID, u.ID, "project_viewer", w.f.adminID, 0, false)
						return err
					},
					committed: func() bool {
						return w.count(&models.ProjectMembership{}, "project_id = ? AND user_id = ?", w.f.projectID, u.ID) > 0
					},
				}
			},
		},
		{name: "transition-verify", eventType: "membership.identity_verified", setup: transition(MembershipInvited, MembershipIdentityVerified)},
		{name: "transition-activate", eventType: "membership.activated", setup: transition(MembershipProvisioned, MembershipActive)},
		{name: "transition-revoke", eventType: "membership.revoked", owed: true, setup: transition(MembershipActive, MembershipRevoked)},
		{
			// The connector is already scoped, so another grant lets one more role
			// read it: a widening, so it fails closed.
			name: "connect-grant-create", eventType: EventConnectRefGrantCreate,
			setup: func(w *govWorld, tag string) govTarget {
				w.connectWorld()
				require.NoError(w.t, w.f.dbA.Create(&models.ConnectRefGrant{RoleID: w.viewerRoleID(), Connector: "gov", RefPrefix: "scoped-" + tag}).Error)
				return govTarget{
					mutate: func() error {
						_, err := w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, w.viewerRoleID(), "gov", "new-"+tag, nil)
						return err
					},
					committed: func() bool { return grants(w, "new-"+tag) == 1 },
				}
			},
		},
		{
			// #5067: a connector's first grant narrows it for its owners but opens
			// ADR-082 delegation to non-owning holders of the role: a widening, so
			// it fails closed (TestCreateConnectRefGrant_FirstGrantOpensDelegation_FailsClosed).
			name: "connect-grant-create-first", eventType: EventConnectRefGrantCreate,
			setup: func(w *govWorld, tag string) govTarget {
				w.connectWorld()
				require.NoError(w.t, w.f.dbA.Where("connector = ?", "gov").Delete(&models.ConnectRefGrant{}).Error)
				return govTarget{
					mutate: func() error {
						_, err := w.c.CreateConnectRefGrant(w.ctx, w.f.adminID, w.viewerRoleID(), "gov", "first-"+tag, nil)
						return err
					},
					committed: func() bool { return grants(w, "first-"+tag) == 1 },
				}
			},
		},
		{
			name: "connect-grant-delete", eventType: EventConnectRefGrantDelete, owed: true,
			setup: func(w *govWorld, tag string) govTarget {
				id := refGrant(w, tag, true)
				return govTarget{
					mutate:    func() error { return w.c.DeleteConnectRefGrant(w.ctx, w.f.adminID, id) },
					committed: func() bool { return grants(w, "del-"+tag) == 0 },
				}
			},
		},
		{
			// Deleting a connector's last grant unscopes it (every principal may
			// read it): a widening, so it fails closed.
			name: "connect-grant-delete-last", eventType: EventConnectRefGrantDelete,
			setup: func(w *govWorld, tag string) govTarget {
				w.connectWorld()
				require.NoError(w.t, w.f.dbA.Where("connector = ?", "gov").Delete(&models.ConnectRefGrant{}).Error)
				id := refGrant(w, tag, false)
				return govTarget{
					mutate:    func() error { return w.c.DeleteConnectRefGrant(w.ctx, w.f.adminID, id) },
					committed: func() bool { return grants(w, "del-"+tag) == 0 },
				}
			},
		},
	}
}

// --- item 4: governance and retention ---

func TestGovernanceRetentionAuditRows_ChangeCommitsWithItsRowOrNothing(t *testing.T) {
	runGovRowKinds(t, governanceRetentionRowKinds())
	t.Run("posture-snapshot/sqlite", func(t *testing.T) { postureSnapshotOutage(t, newGovWorld(t, newCTAReviewSQLite(t))) })
	t.Run("posture-snapshot/postgres", func(t *testing.T) { postureSnapshotOutage(t, newGovWorld(t, newCTAReview(t))) })
}

func governanceRetentionRowKinds() []govRowKind {
	old := func() time.Time { return time.Now().Add(-48 * time.Hour) }
	return []govRowKind{
		{
			name: "break-glass-review", eventType: EventBreakGlassReviewed,
			setup: func(w *govWorld, tag string) govTarget {
				u := w.f.user("bg-"+tag, "")
				a := &models.BreakGlassActivation{ProjectID: w.f.projectID, UserID: u.ID, RoleName: "project_admin",
					Justification: "incident " + tag, State: "expired", CreatedAt: old()}
				require.NoError(w.t, w.f.dbA.Create(a).Error)
				return govTarget{
					mutate: func() error {
						return w.c.ReviewBreakGlass(w.ctx, w.f.adminID, w.f.projectID, a.ID, "reviewed after the incident "+tag)
					},
					committed: func() bool {
						var cur models.BreakGlassActivation
						require.NoError(w.t, w.f.dbA.First(&cur, a.ID).Error)
						return cur.ReviewedBy != 0
					},
				}
			},
		},
		{
			name: "access-review-attest", eventType: EventAccessReviewAttested,
			setup: func(w *govWorld, tag string) govTarget {
				u := w.f.user("rev-"+tag, "project_viewer")
				camp := &models.AccessReviewCampaign{ProjectID: w.f.projectID, Name: "gov " + tag, State: CampaignStateOpen,
					CreatedBy: w.f.adminID, CreatedAt: time.Now()}
				require.NoError(w.t, w.f.dbA.Create(camp).Error)
				item := &models.AccessReviewItem{CampaignID: camp.ID, PrincipalType: "user", PrincipalID: u.ID,
					PrincipalName: u.Username, Source: "role", RoleID: w.viewerRoleID(), RoleName: "project_viewer",
					Decision: ReviewItemPending}
				require.NoError(w.t, w.f.dbA.Create(item).Error)
				return govTarget{
					mutate: func() error {
						return w.c.DecideAccessReviewItem(w.ctx, w.f.adminID, w.f.projectID, camp.ID, item.ID, "attest", "still needed")
					},
					committed: func() bool {
						return w.count(&models.AccessReviewItem{}, "id = ? AND decision = ?", item.ID, ReviewItemPending) == 0
					},
				}
			},
		},
		{
			name: "anomaly-acknowledge", eventType: EventAnomalyAcknowledged,
			setup: func(w *govWorld, tag string) govTarget {
				a := &models.AnomalyAlert{SecretName: "s-" + tag, AlertType: "new_ip", Severity: "high",
					Description: "gov " + tag, AccessedBy: "gov-" + tag, IPAddress: "198.51.100.7", DetectedAt: time.Now()}
				require.NoError(w.t, w.f.dbA.Create(a).Error)
				return govTarget{
					mutate:    func() error { return w.c.AcknowledgeAnomalyAlert(w.ctx, w.f.adminID, a.ID) },
					committed: func() bool { return w.count(&models.AnomalyAlert{}, "id = ? AND acknowledged = ?", a.ID, true) == 1 },
				}
			},
		},
		{
			// The chain is already in the current encoding, so the re-encoding
			// rewrites nothing visible: the change is observed as the migration's
			// own row heading the chain, and the chain must verify either way.
			name: "audit-chain-migrate", eventType: "audit.chain_migrated",
			setup: func(w *govWorld, tag string) govTarget {
				before := w.rows("audit.chain_migrated")
				return govTarget{
					mutate: func() error {
						_, err := w.c.MigrateAuditChainEncoding(w.ctx, w.f.adminID, false)
						return err
					},
					committed: func() bool { return w.rows("audit.chain_migrated") > before },
				}
			},
		},
		{
			name: "purge-soft-deletes", eventType: "data.purged",
			setup: func(w *govWorld, tag string) govTarget {
				u := w.f.user("purge-"+tag, "")
				require.NoError(w.t, w.f.dbA.Model(&models.User{}).Where("id = ?", u.ID).Update("deleted_at", old()).Error)
				return govTarget{
					mutate: func() error {
						_, err := w.c.PurgeExpiredSoftDeletes(w.ctx, time.Now().Add(-time.Hour))
						return err
					},
					committed: func() bool {
						var n int64
						require.NoError(w.t, w.f.dbA.Unscoped().Model(&models.User{}).Where("id = ?", u.ID).Count(&n).Error)
						return n == 0
					},
				}
			},
		},
		{
			name: "purge-compliance-records", eventType: "data.retention_purged",
			setup: func(w *govWorld, tag string) govTarget {
				a := &models.AnomalyAlert{SecretName: "s-" + tag, AlertType: "new_ip", Severity: "low", Description: "gov " + tag,
					AccessedBy: "gov-" + tag, IPAddress: "198.51.100.8", DetectedAt: old().Add(-72 * time.Hour), Acknowledged: true}
				require.NoError(w.t, w.f.dbA.Create(a).Error)
				return govTarget{
					mutate: func() error {
						_, err := w.c.PurgeExpiredComplianceRecords(w.ctx, time.Now(), RetentionPolicy{AnomalyAlertsDays: 1})
						return err
					},
					committed: func() bool { return w.count(&models.AnomalyAlert{}, "id = ?", a.ID) == 0 },
				}
			},
		},
		{
			name: "prune-login-attempts", eventType: "data.login_attempts_pruned",
			setup: func(w *govWorld, tag string) govTarget {
				ip := "prune-" + tag
				require.NoError(w.t, w.f.dbA.Create(&models.LoginAttempt{IP: ip, AttemptedAt: old()}).Error)
				return govTarget{
					mutate: func() error {
						_, err := w.c.PruneLoginAttempts(w.ctx, time.Time{}, w.f.adminID)
						return err
					},
					committed: func() bool { return w.count(&models.LoginAttempt{}, "ip = ?", ip) == 0 },
				}
			},
		},
	}
}

// postureSnapshotOutage: a refused security.posture_setting_changed row leaves the
// previous snapshot in place, so the next start reports the change again. Red on
// main: the snapshot was saved anyway and the change was never reported.
func postureSnapshotOutage(t *testing.T, w *govWorld) {
	const key = "gov.test_setting"
	snapshot := func() string {
		raw, found, err := w.c.Storage().GetSystemMetadata(w.ctx, securityPostureSnapshotMetadataKey)
		require.NoError(t, err)
		require.True(t, found)
		return raw
	}
	w.c.ReconcileSecurityPostureSnapshot(w.ctx, map[string]string{key: "false"})
	baseline := snapshot()
	changes := func() int64 { return w.rows(EventSecurityPostureSettingChanged) }

	before := changes()
	w.outage.arm(EventSecurityPostureSettingChanged)
	w.c.ReconcileSecurityPostureSnapshot(w.ctx, map[string]string{key: "true"})
	fired := w.outage.fired()
	w.outage.arm("")
	require.Positive(t, fired, "the change event was never attempted")
	require.Equal(t, before, changes(), "the refused change row must not exist")
	require.Equal(t, baseline, snapshot(), "a refused change event must leave the previous snapshot in place")

	w.c.ReconcileSecurityPostureSnapshot(w.ctx, map[string]string{key: "true"})
	require.EqualValues(t, 1, changes()-before, "the next start must report the change the refused row missed")
	require.NotEqual(t, baseline, snapshot(), "once the change is recorded the new snapshot is saved")

	v, err := w.c.Storage().VerifyAuditChain(context.Background(), nil)
	require.NoError(t, err)
	require.True(t, v.Valid, v.Reason)
}

// TestPurgeAuditLogs_RefusedPurgeRowStillLeavesSignedReAnchor pins why PurgeAuditLogs
// is not moved into a fail-closed transaction (#4718): its system.audit_purge row
// is written after the commit, but the delete commits together with a SIGNED
// re-anchor that records the cumulative count of purged chained rows. So when the
// audit log refuses the row, the purge is still on record: the anchor counts it
// and the chain verifies from it. Passes on main and with this change; it fails if
// the re-anchor stops being written with the delete or stops counting.
func TestPurgeAuditLogs_RefusedPurgeRowStillLeavesSignedReAnchor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c, _, fixed := newReanchorTestCore(t)
	for i := range 5 {
		logChainedEvent(t, c, "secret.read", fixed.AddDate(0, 0, -(40+i)))
	}
	for i := range 3 {
		logChainedEvent(t, c, "secret.updated", fixed.AddDate(0, 0, -(1+i)))
	}
	base := c.storage
	c.storage = failLogAuditEventStorage(base, "system.audit_purge")
	res, err := c.PurgeAuditLogs(ctx, AuditLogRetentionConfig{RetentionDays: 30, ActorID: 1})
	c.storage = base
	require.NoError(t, err)
	require.EqualValues(t, 5, res.DeletedCount)

	var rows int64
	require.NoError(t, c.storage.(interface{ DB() *gorm.DB }).DB().Model(&models.AuditEvent{}).
		Where("event_type = ?", "system.audit_purge").Count(&rows).Error)
	require.Zero(t, rows, "precondition: the purge row was refused")

	anchor, err := c.loadAuditRetentionAnchor(ctx)
	require.NoError(t, err)
	require.NotNil(t, anchor, "the purge must leave a signed re-anchor, committed with the delete")
	require.EqualValues(t, 5, anchor.PurgedEvents, "the re-anchor must count the purged chained rows: it is the purge's record")
	v, err := c.VerifyAuditChain(ctx) // composes the raw walk with the retention anchor
	require.NoError(t, err)
	require.True(t, v.Valid, "the surviving chain verifies from the re-anchor: %s", v.Reason)
	require.EqualValues(t, 3, v.ChainedEvents, "the 3 surviving events, and no purge row")
}
