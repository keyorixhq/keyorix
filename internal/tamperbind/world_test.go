package tamperbind

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// sqliteQuery is the production-shaped DSN query used by the audit fixtures.
const sqliteQuery = "?_busy_timeout=10000&_journal_mode=WAL&_txlock=immediate"

var checkpointKey = func() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = 0x7
	}
	return k
}()

// secretRef is one seeded secret and the plaintext of each of its versions
// (index 0 = version 1). The plaintexts are all distinct so a read that
// returns another row's value is detectable.
type secretRef struct {
	ID        uint
	ProjectID uint
	Name      string
	Plain     []string
}

func (s secretRef) latest() string { return s.Plain[len(s.Plain)-1] }

// world is a file-backed SQLite store built through the real core API.
type world struct {
	t        testing.TB
	path     string
	db       *gorm.DB
	core     *core.KeyorixCore
	enc      *encryption.Service
	ctx      context.Context
	secrets  []secretRef
	provider ports.EncryptionProvider
	noops    int // damage cases skipped because the damaged bytes decode to the identical row
}

// newWorld builds 2 projects, 5 secrets with 2-3 versions each and the audit
// rows the real API writes for them, plus extra directly logged audit rows with
// distinct hashed-column values and two signed checkpoints.
func newWorld(t testing.TB) *world { return newWorldWith(t, nil) }

// newWorldWith is newWorld with the secret-value encryptor optionally wrapped
// (the red-proof seam: a mutant encryptor is injected here, no production edit).
func newWorldWith(t testing.TB, wrap func(*encryption.Service) ports.EncryptionProvider) *world {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	path := filepath.Join(t.TempDir(), "tamper.db")
	db, err := gorm.Open(sqlitedialect.Open(path+sqliteQuery), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Project{}, &models.Environment{}, &models.SecretNode{},
		&models.SecretVersion{}, &models.SecretAccessSchedule{}, &models.AuditEvent{}, &models.SecretAccessLog{},
		&models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}))
	for p := uint(1); p <= 2; p++ {
		require.NoError(t, db.Create(&models.Project{ID: p, Name: fmt.Sprintf("p%d", p)}).Error)
		require.NoError(t, db.Create(&models.Environment{ID: p, ProjectID: p, Name: fmt.Sprintf("e%d", p)}).Error)
	}
	enc := encryption.NewService(&config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}, t.TempDir())
	require.NoError(t, enc.Initialize("tamper-passphrase"))

	local := store.NewLocalStorage(db)
	c := core.NewKeyorixCore(local)
	var provider ports.EncryptionProvider = enc
	if wrap != nil {
		provider = wrap(enc)
	}
	c.SetSecretValueEncryptor(provider)
	c.SetAuditCheckpointKey(checkpointKey, "v1")
	w := &world{t: t, path: path, db: db, core: c, enc: enc, ctx: context.Background(), provider: provider}

	layout := []struct {
		project uint
		nvers   int
	}{{1, 3}, {1, 2}, {1, 2}, {2, 3}, {2, 2}}
	for i, l := range layout {
		ref := secretRef{ProjectID: l.project, Name: fmt.Sprintf("sec-%d", i)}
		ref.Plain = append(ref.Plain, fmt.Sprintf("value-s%d-v1-%s", i, "A"))
		n, err := c.CreateSecret(w.ctx, &core.CreateSecretRequest{
			Name: ref.Name, Value: []byte(ref.Plain[0]), ProjectID: l.project, EnvironmentID: l.project,
			Type: "password", CreatedBy: "tamper-test",
		})
		require.NoError(t, err)
		ref.ID = n.ID
		for v := 2; v <= l.nvers; v++ {
			val := fmt.Sprintf("value-s%d-v%d-%s", i, v, "B")
			_, err := c.UpdateSecret(w.ctx, &core.UpdateSecretRequest{ID: n.ID, Value: []byte(val), UpdatedBy: "tamper-test"})
			require.NoError(t, err)
			ref.Plain = append(ref.Plain, val)
		}
		w.secrets = append(w.secrets, ref)
	}
	// Extra audit rows with distinct values in every hashed column.
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	tr, fa := true, false
	uid, sid, pid, mid := uint(7), uint(3), uint(2), uint(5)
	for i := range 4 {
		ev := &models.AuditEvent{
			EventType: fmt.Sprintf("tamper.probe.%d", i), IPAddress: fmt.Sprintf("10.0.0.%d", i+1),
			Description: fmt.Sprintf("probe event %d", i), Success: &tr, EventTime: base.Add(time.Duration(i) * time.Second),
			ActorType: "user", Diff: fmt.Sprintf(`{"n":%d}`, i),
		}
		if i%2 == 1 {
			ev.UserID, ev.SecretNodeID, ev.ProjectID, ev.Success, ev.MachineIdentityID = &uid, &sid, &pid, &fa, &mid
		}
		require.NoError(t, local.LogAuditEvent(w.ctx, ev))
	}
	for range 2 {
		_, written, err := c.WriteAuditCheckpoint(w.ctx)
		require.NoError(t, err)
		require.True(t, written)
		require.NoError(t, local.LogAuditEvent(w.ctx, &models.AuditEvent{EventType: "tamper.probe.cp", Description: "between checkpoints",
			Success: &tr, EventTime: time.Now().UTC(), ActorType: "user"}))
	}
	return w
}

// freshCore returns a core over a NEW LocalStorage on the same database: a cold
// latest-version / schedule cache, as after a restart or on another replica.
// Every oracle read goes through one. The warm cache is validated only by the newest
// row's (id, version_number, read_count, cache_epoch), so an in-place edit of its
// ciphertext or metadata is invisible to a warm process; reading through the warm
// core would make the ciphertext cases vacuous (see docs/fuzzing/tamper-binding.md).
func (w *world) freshCore() *core.KeyorixCore {
	c := core.NewKeyorixCore(store.NewLocalStorage(w.db))
	c.SetSecretValueEncryptor(w.provider)
	c.SetAuditCheckpointKey(checkpointKey, "v1")
	return c
}
