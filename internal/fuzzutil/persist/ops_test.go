package persist_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/persist"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ops_test.go wires the persist driver to real core operations of different
// kinds over an on-disk SQLite file: a catalog create, a secret create (encrypted
// value plus version), a value update (a new version), a delete, an access-request
// workflow step with a best-effort notification, and a session revocation whose
// audit row is owed. Core's value read writes nothing (read auditing sits above
// core), so it has no state for this oracle to check and is not wired.

const (
	adminName    = "persist-admin"
	seedFailed   = "project.environment_seed_failed"
	notifyFailed = "notification.failed"
)

// newEncryption derives one key directory per test: the wired operations never
// touch key files, so every world of the test shares it.
func newEncryption(t testing.TB) *encryption.Service {
	t.Helper()
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	if err := enc.Initialize("persist-oracle-fixture-passphrase"); err != nil {
		t.Fatalf("encryption: %v", err)
	}
	return enc
}

func coreConfig(t testing.TB) persist.Config {
	t.Helper()
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	enc := newEncryption(t)
	return persist.Config{
		Bind: func(s *persist.Session) error {
			c := core.NewKeyorixCore(s.Faulty)
			c.SetSecretValueEncryptor(enc)
			if !c.SecretValueEncryptionActive() {
				return errors.New("secret-value encryption did not activate")
			}
			s.App = c
			return nil
		},
		// The server writes owed audit rows from its audit_owed_backfill job
		// (server/scheduler_audit_owed_backfill.go); a reopen runs that pass once.
		Recover: func(ctx context.Context, s *persist.Session) error {
			_, err := core.NewKeyorixCore(s.Store).BackfillPendingAuditEvents(ctx)
			return err
		},
		Verify: func(ctx context.Context, s *persist.Session) error {
			v, err := core.NewKeyorixCore(s.Store).VerifyAuditChain(ctx)
			if err != nil {
				return fmt.Errorf("audit chain: %w", err)
			}
			if !v.Valid {
				return fmt.Errorf("audit chain broken: %s", v.Reason)
			}
			return nil
		},
		Snapshot: func(_ context.Context, s *persist.Session) (string, error) {
			// A seed failure is accounted for by create-project's own rule; a failed
			// best-effort notification is recorded after the operation committed
			// (core notifications.go) and is not part of any operation's unit.
			return query(s, `SELECT event_type || ' ' || COUNT(*) FROM audit_events WHERE event_type NOT IN (?, ?)
				GROUP BY event_type ORDER BY event_type`, seedFailed, notifyFailed)
		},
	}
}

func app(s *persist.Session) *core.KeyorixCore { return s.App.(*core.KeyorixCore) }

func db(s *persist.Session) *gorm.DB { return s.Store.(interface{ DB() *gorm.DB }).DB() }

// query renders a single-column result as lines.
func query(s *persist.Session, sql string, args ...any) (string, error) {
	var rows []string
	err := db(s).Raw(sql, args...).Scan(&rows).Error
	return strings.Join(rows, "\n"), err
}

func name(fx persist.Fixture, what string) string {
	return fmt.Sprintf("persist-%s-%d", what, fx["seq"])
}

// admin bootstraps the install once per base file and returns the admin's ID.
func admin(ctx context.Context, s *persist.Session) (uint, error) {
	if u, err := s.Store.GetUserByUsername(ctx, adminName); err == nil {
		return u.ID, nil
	}
	app(s).SetBootstrapToken("persist-bootstrap")
	res, err := app(s).BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: adminName, Email: "persist-admin@example.com", Password: "PersistOracle123!", Token: "persist-bootstrap",
	})
	if err != nil {
		return 0, err
	}
	return res.User.ID, nil
}

func actorCtx(ctx context.Context, fx persist.Fixture) context.Context {
	return core.WithMutationAuditActor(ctx, fx["admin"].(uint))
}

// setupSecret creates the admin, a project and one secret in its first environment.
func setupSecret(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
	id, err := admin(ctx, s)
	if err != nil {
		return err
	}
	fx["admin"] = id
	p, err := app(s).CreateProject(actorCtx(ctx, fx), name(fx, "proj"), "")
	if err != nil {
		return err
	}
	envs, err := s.Store.ListEnvironmentsByProject(ctx, p.ID)
	if err != nil || len(envs) == 0 {
		return fmt.Errorf("environments of %d: %v", p.ID, err)
	}
	fx["project"], fx["env"] = p.ID, envs[0].ID
	if fx["no-secret"] == true {
		return nil
	}
	sec, err := createSecret(ctx, s, fx)
	if err != nil {
		return err
	}
	fx["secret"] = sec.ID
	return nil
}

func createSecret(ctx context.Context, s *persist.Session, fx persist.Fixture) (*models.SecretNode, error) {
	return app(s).CreateSecret(actorCtx(ctx, fx), &core.CreateSecretRequest{
		Name: name(fx, "secret"), Value: []byte("value-" + name(fx, "secret")), Type: "password",
		ProjectID: fx["project"].(uint), EnvironmentID: fx["env"].(uint),
		CreatedBy: adminName, OwnerID: fx["admin"].(uint),
	})
}

// secretState is the secret's live rows, its version count and a digest of the
// value it decrypts to (keys intact: an undecryptable value is a state change).
func secretState(ctx context.Context, s *persist.Session, fx persist.Fixture) (string, error) {
	rows, err := query(s, `SELECT name || ' deleted=' || (deleted_at IS NOT NULL) || ' versions=' ||
		(SELECT COUNT(*) FROM secret_versions v WHERE v.secret_node_id = n.id)
		FROM secret_nodes n WHERE project_id = ? AND name = ? ORDER BY id`, fx["project"], name(fx, "secret"))
	if err != nil || rows == "" {
		return rows, err
	}
	var live models.SecretNode
	if err := db(s).Where("project_id = ? AND name = ? AND deleted_at IS NULL", fx["project"], name(fx, "secret")).First(&live).Error; err != nil {
		return rows + "\nno live row", nil //nolint:nilerr // absence is the state being described
	}
	v, err := app(s).GetSecretValue(ctx, live.ID)
	if err != nil {
		return rows + "\nvalue: " + err.Error(), nil //nolint:nilerr // an undecryptable value is the state being described
	}
	return fmt.Sprintf("%s\nvalue sha256 %x", rows, sha256.Sum256(v)), nil
}

func targets() []persist.Target {
	return []persist.Target{
		{
			Name: "create-project",
			Setup: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				id, err := admin(ctx, s)
				if err != nil {
					return err
				}
				fx["admin"] = id
				// The number of default environments, read from an unfaulted create
				// rather than restated here.
				probe, err := app(s).CreateProject(actorCtx(ctx, fx), name(fx, "probe"), "")
				if err != nil {
					return err
				}
				envs, err := s.Store.ListEnvironmentsByProject(ctx, probe.ID)
				fx["envs"] = len(envs)
				return err
			},
			Run: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				_, err := app(s).CreateProject(actorCtx(ctx, fx), name(fx, "proj"), "")
				return err
			},
			// Default-environment seeding is non-fatal by contract (CreateProject):
			// the project commits and a seed failure is audited. So the unit is the
			// project row plus "every default environment exists, or a seed failure
			// is on record".
			Snapshot: func(_ context.Context, s *persist.Session, fx persist.Fixture) (string, error) {
				return query(s, `SELECT p.name || CASE
					WHEN (SELECT COUNT(*) FROM environments e WHERE e.project_id = p.id) = ? THEN ' envs complete'
					WHEN EXISTS (SELECT 1 FROM audit_events a WHERE a.event_type = ?) THEN ' envs complete'
					ELSE ' envs=' || (SELECT COUNT(*) FROM environments e WHERE e.project_id = p.id) END
					FROM projects p WHERE p.name = ? ORDER BY p.id`, fx["envs"], seedFailed, name(fx, "proj"))
			},
		},
		{
			Name: "create-secret",
			Setup: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				fx["no-secret"] = true
				return setupSecret(ctx, s, fx)
			},
			Run: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				_, err := createSecret(ctx, s, fx)
				return err
			},
			Snapshot: secretState,
		},
		{
			Name:  "delete-secret",
			Setup: setupSecret,
			Run: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				return app(s).DeleteSecret(actorCtx(ctx, fx), fx["secret"].(uint))
			},
			Snapshot: secretState,
		},
		{
			Name:  "update-secret",
			Setup: setupSecret,
			Run: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				_, err := app(s).UpdateSecret(actorCtx(ctx, fx), &core.UpdateSecretRequest{
					ID: fx["secret"].(uint), Value: []byte("updated-" + name(fx, "secret")),
					UpdatedBy: adminName, UserID: fx["admin"].(uint),
				})
				return err
			},
			Snapshot: secretState,
		},
		{
			Name: "request-access",
			Setup: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				if err := setupSecret(ctx, s, fx); err != nil {
					return err
				}
				return setupUser(ctx, s, fx)
			},
			Run: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				_, err := app(s).RequestSecretAccess(ctx, fx["secret"].(uint), fx["user"].(uint), "persist oracle")
				return err
			},
			Snapshot: func(_ context.Context, s *persist.Session, fx persist.Fixture) (string, error) {
				return query(s, `SELECT user_id || ' ' || state FROM access_requests WHERE secret_id = ? ORDER BY id`, fx["secret"])
			},
		},
		{
			Name: "revoke-sessions",
			Setup: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				id, err := admin(ctx, s)
				if err != nil {
					return err
				}
				fx["admin"] = id
				if err := setupUser(ctx, s, fx); err != nil {
					return err
				}
				exp := time.Now().Add(24 * time.Hour)
				for i := range 2 {
					if _, err := s.Store.CreateSession(ctx, &models.Session{
						UserID: fx["user"].(uint), SessionToken: fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(name(fx, "tok"), i)))),
						ExpiresAt: &exp, AbsoluteExpiresAt: &exp,
					}); err != nil {
						return err
					}
				}
				return nil
			},
			Run: func(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
				_, err := app(s).RevokeUserSessions(ctx, fx["admin"].(uint), fx["user"].(uint))
				return err
			},
			Snapshot: func(_ context.Context, s *persist.Session, fx persist.Fixture) (string, error) {
				return query(s, `SELECT 'sessions ' || COUNT(*) FROM sessions WHERE user_id = ?`, fx["user"])
			},
		},
	}
}

func setupUser(ctx context.Context, s *persist.Session, fx persist.Fixture) error {
	u, err := s.Store.CreateUser(ctx, &models.User{
		Username: name(fx, "user"), UsernameFolded: name(fx, "user"),
		Email: name(fx, "user") + "@example.com", EmailFolded: name(fx, "user") + "@example.com", IsActive: true,
	})
	if err != nil {
		return err
	}
	fx["user"] = u.ID
	return nil
}

// knownOpen lists violations filed and not yet fixed (see persist.KnownOpen).
var knownOpen []persist.KnownOpen

// TestPersistOracle runs every wired operation at every fault point: each storage
// call failed once and crashed once, then the database reopened and checked.
func TestPersistOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("persist oracle: one database reopen per fault point; skipped with -short")
	}
	for _, target := range targets() {
		t.Run(target.Name, func(t *testing.T) {
			cfg := coreConfig(t)
			cfg.KnownOpen = knownOpen
			rep := persist.Explore(t, cfg, target)
			t.Logf("%s: %d storage calls, %d fault points, %d did not fire, %d violations",
				target.Name, rep.Calls, rep.Points, rep.Unfired, len(rep.Violations))
		})
	}
}

// FuzzPersistSequence lets the fuzzer pick a sequence of up to three wired
// operations and one fault point in it.
func FuzzPersistSequence(f *testing.F) {
	f.Add([]byte{0, 1, 0, 3})
	f.Add([]byte{1, 0, 1, 0, 9})
	f.Add([]byte{2, 2, 4, 5, 0, 30})
	f.Fuzz(func(t *testing.T, data []byte) {
		seq, pick := persist.Decode(data, targets())
		if len(seq) == 0 {
			return
		}
		cfg := coreConfig(t)
		cfg.KnownOpen = knownOpen
		cfg.Select = pick
		persist.Explore(t, cfg, seq...)
	})
}
