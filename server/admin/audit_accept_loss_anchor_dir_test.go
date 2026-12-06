package admin

// ADR-129 §5.2 / §6 tests 0-6: `admin audit accept-loss` reads a directory of
// export-checkpoint files (--anchor-dir, repeatable) as its witness, on SQLite
// and on PostgreSQL (KEYORIX_TEST_PG_DSN). Each test drives the command the
// way runAcceptLoss does (flags, acceptLossRequest, acceptLoss) against a real
// store; the PostgreSQL leg runs the command on its own *gorm.DB, as a
// separate admin process would.
//
// Flags are set by name through the cobra command, so on a tree without
// --anchor-dir these tests compile and fail at run time ("unknown flag").

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlite "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	storelib "github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/testutil/pgdsn"
)

// alDirEnv is one deployment for the anchor-directory tests: cfg and a store
// opened the way the admin command opens it (a fresh *gorm.DB), db the
// handle the test uses to damage the database behind keyorix's back.
type alDirEnv struct {
	cfg     *config.Config
	db      *gorm.DB
	backend string
	open    func() *storelib.LocalStorage
}

func alDirRun(t *testing.T, body func(t *testing.T, e *alDirEnv)) {
	t.Helper()
	require.NoError(t, i18n.InitializeForTesting())
	tables := []any{&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}}
	t.Run("sqlite", func(t *testing.T) {
		resetAcceptLossFlags(t)
		resetAcceptLossAnchorDirs(t)
		dbPath := filepath.Join(t.TempDir(), "secrets.db")
		open := func() *gorm.DB {
			db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: logger.Discard})
			require.NoError(t, err)
			t.Cleanup(func() {
				if s, e := db.DB(); e == nil {
					_ = s.Close()
				}
			})
			return db
		}
		db := open()
		require.NoError(t, db.AutoMigrate(tables...))
		cfg := &config.Config{}
		cfg.Storage.Type = "local"
		cfg.Storage.Database.Path = dbPath
		body(t, &alDirEnv{cfg: cfg, db: db, backend: "sqlite", open: func() *storelib.LocalStorage { return storelib.NewLocalStorage(open()) }})
	})
	t.Run("postgres", func(t *testing.T) {
		base := os.Getenv("KEYORIX_TEST_PG_DSN")
		if base == "" {
			t.Skip("KEYORIX_TEST_PG_DSN not set")
		}
		resetAcceptLossFlags(t)
		resetAcceptLossAnchorDirs(t)
		dsn := pgdsn.IsolatedDatabase(t, base, "admin_alanchor")
		open := func() *gorm.DB {
			db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
			require.NoError(t, err)
			t.Cleanup(func() {
				if s, e := db.DB(); e == nil {
					_ = s.Close()
				}
			})
			return db
		}
		db := open()
		require.NoError(t, db.AutoMigrate(tables...))
		cfg := &config.Config{}
		cfg.Storage.Type = "postgres"
		body(t, &alDirEnv{cfg: cfg, db: db, backend: "postgres", open: func() *storelib.LocalStorage { return storelib.NewLocalStorage(open()) }})
	})
}

// resetAcceptLossAnchorDirs clears --anchor-dir before and after the test
// (a no-op where the flag does not exist; the test then fails on Set).
func resetAcceptLossAnchorDirs(t *testing.T) {
	t.Helper()
	reset := func() {
		if f := acceptLossCmd.Flags().Lookup("anchor-dir"); f != nil {
			if sv, ok := f.Value.(interface{ Replace([]string) error }); ok {
				_ = sv.Replace(nil)
			}
			f.Changed = false
		}
	}
	reset()
	t.Cleanup(reset)
}

func setAnchorDirs(t *testing.T, dirs ...string) {
	t.Helper()
	resetAcceptLossAnchorDirs(t)
	for _, d := range dirs {
		require.NoError(t, acceptLossCmd.Flags().Set("anchor-dir", d), "accept-loss has a repeatable --anchor-dir")
	}
}

// alLogEvents appends n audit events.
func alLogEvents(t *testing.T, st *storelib.LocalStorage, n int) {
	t.Helper()
	ok := true
	for range n {
		require.NoError(t, st.LogAuditEvent(context.Background(), &models.AuditEvent{EventType: "secret.read", Description: "read",
			Success: &ok, ActorType: "test", EventTime: time.Now().UTC()}))
	}
}

func alCore(st *storelib.LocalStorage) *core.KeyorixCore {
	c := core.NewKeyorixCore(st)
	c.SetAuditCheckpointKey(acceptLossTestKey, "v1")
	return c
}

// writeAnchor writes the newest checkpoint as an export-checkpoint file
// (export-checkpoint's own bytes: the bundle, indented) and returns its path.
func writeAnchor(t *testing.T, st *storelib.LocalStorage, dir, name string) string {
	t.Helper()
	cp, err := st.LatestAuditCheckpoint(context.Background())
	require.NoError(t, err)
	require.NotNil(t, cp)
	b := &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: uint64(cp.HeadID), HeadHash: cp.HeadHash,
		KeyVersion: cp.KeyVersion, Signature: cp.Signature}
	return writeBundle(t, dir, name, b)
}

func writeBundle(t *testing.T, dir, name string, b *auditverify.ExternalAnchorBundle) string {
	t.Helper()
	data, err := json.MarshalIndent(b, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

// alRollback is the drill's step 6 shape: a checkpointed 10-row chain, three
// more rows certified by a second checkpoint that is exported into dir as
// "anchor-after.json", then the database metadata put back to before that
// checkpoint, the two newest rows cut and row 4 deleted. Only the anchor
// still certifies the cut tail. It returns the anchor path and its head.
func alRollback(t *testing.T, e *alDirEnv, dir string) (string, *models.AuditCheckpoint) {
	t.Helper()
	ctx := context.Background()
	st := e.open()
	c := alCore(st)
	alLogEvents(t, st, 10)
	old, _, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	var hw models.SystemMetadata
	require.NoError(t, e.db.Where(&models.SystemMetadata{Key: "audit_checkpoint_highwater"}).First(&hw).Error)

	alLogEvents(t, st, 3)
	cp, _, err := c.WriteAuditCheckpoint(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(13), cp.ChainedEvents, "precondition")
	anchor := writeAnchor(t, st, dir, "anchor-after.json")

	require.NoError(t, e.db.Where("id > ?", old.ID).Delete(&models.AuditCheckpoint{}).Error)
	require.NoError(t, e.db.Model(&models.SystemMetadata{}).Where(&models.SystemMetadata{Key: "audit_checkpoint_highwater"}).Update("value", hw.Value).Error)
	require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id >= ?", cp.HeadID-1).Error)
	require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
	return anchor, cp
}

// alGapOnly is a checkpointed 10-row chain with row 4 deleted (nothing cut).
func alGapOnly(t *testing.T, e *alDirEnv) {
	t.Helper()
	st := e.open()
	alLogEvents(t, st, 10)
	_, _, err := alCore(st).WriteAuditCheckpoint(context.Background())
	require.NoError(t, err)
	require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
}

// runAL runs the command with the flags set and returns its stdout and error.
func runAL(t *testing.T, e *alDirEnv) (string, error) {
	t.Helper()
	req, err := acceptLossRequest()
	if err != nil {
		return "", err
	}
	return captureStdout(t, func() error {
		return acceptLoss(context.Background(), e.cfg, e.open(), acceptLossTestKey, "v1", req)
	})
}

func sealCount(t *testing.T, e *alDirEnv) int {
	t.Helper()
	var n int64
	require.NoError(t, e.db.Model(&models.AuditEvent{}).Where("event_type = ?", "system.audit_loss_accepted").Count(&n).Error)
	return int(n)
}

// Test 0 (characterisation, green before --anchor-dir existed): metadata
// rolled back below an exported anchor, tail rows deleted, --anchor <file>
// given, the truncation head not named: refused. Pins ADR-129 §2's
// code-reading claim that step 6's property is reachable with --anchor.
func TestAcceptLoss_Postgres_AnchorFlagRefusesUnnamedHead(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		anchor, cp := alRollback(t, e, t.TempDir())
		acceptLossFlags(5)
		acceptLossAnchorFile = anchor
		acceptLossConfirm = true
		_, err := runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused)
		assert.Contains(t, err.Error(), fmt.Sprintf("audit event #%d is gone: name it", cp.HeadID))
		assert.Equal(t, 0, sealCount(t, e), "nothing written")

		acceptLossBrokenIDs = []uint{5, cp.HeadID}
		out, err := runAL(t, e)
		require.NoError(t, err)
		assert.Contains(t, out, "certified before the loss: 13 events through #13 (external anchor)")
		// No --anchor-dir: the note that nothing outside the database
		// certifies the trail is printed on PostgreSQL only.
		assert.Equal(t, e.backend == "postgres", strings.Contains(out, "no anchor directory read"))
		assert.Equal(t, 1, sealCount(t, e))
	})
}

// Test 1: the drill's step 6 shape with the anchor in a directory and no
// --anchor: the plan counts the newest anchor in "certified before the
// loss", refuses until its missing head is named (naming the file and the
// head), then seals, and says to export a fresh anchor into the directory.
func TestAcceptLoss_AnchorDir_IsTheWitness(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		dir := t.TempDir()
		anchor, cp := alRollback(t, e, dir)
		acceptLossFlags(5)
		setAnchorDirs(t, dir)
		acceptLossConfirm = true

		_, err := runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused, "the anchor's head is gone and not named")
		assert.Contains(t, err.Error(), anchor, "the refusal names the file")
		assert.Contains(t, err.Error(), fmt.Sprintf("--first-broken-id %d", cp.HeadID), "and the head")
		assert.Equal(t, 0, sealCount(t, e), "nothing written")

		acceptLossConfirm = false
		acceptLossBrokenIDs = []uint{5, cp.HeadID}
		out, err := runAL(t, e)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was written")
		assert.Contains(t, out, "anchors read from: "+dir)
		assert.Contains(t, out, "1 authenticate under the current key and seal list")
		assert.Contains(t, out, fmt.Sprintf("certified before the loss: 13 events through #13 (anchor file %s)", anchor))
		assert.Contains(t, out, "pass each with --anchor-dir before you confirm")

		acceptLossConfirm = true
		out, err = runAL(t, e)
		require.NoError(t, err)
		assert.Contains(t, out, "Accepted: seal #1")
		assert.Contains(t, out, "export a fresh anchor into "+dir+" now: until you do, the newest anchor there is from before this seal")
		assert.Equal(t, 1, sealCount(t, e))
	})
}

// Test 2: a --anchor-dir that is missing or unreadable, or holds a file that
// cannot be read, refuses before anything is planned, naming the path.
func TestAcceptLoss_AnchorDir_MissingOrUnreadable_Refused(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		alGapOnly(t, e)
		acceptLossFlags(5)
		acceptLossConfirm = true

		missing := filepath.Join(t.TempDir(), "not-mounted")
		setAnchorDirs(t, missing)
		_, err := runAL(t, e)
		require.Error(t, err)
		assert.Contains(t, err.Error(), missing)
		assert.Equal(t, 0, sealCount(t, e))

		notDir := writeBundle(t, t.TempDir(), "file.json", &auditverify.ExternalAnchorBundle{HeadHash: "x", Signature: "y"})
		setAnchorDirs(t, notDir)
		_, err = runAL(t, e)
		require.Error(t, err)
		assert.Contains(t, err.Error(), notDir)

		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Log("permission cases skipped: running as root or on windows (mode bits do not deny)")
			return
		}
		locked := t.TempDir()
		require.NoError(t, os.Chmod(locked, 0o000))
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		setAnchorDirs(t, locked)
		_, err = runAL(t, e)
		require.Error(t, err)
		assert.Contains(t, err.Error(), locked)

		withFile := t.TempDir()
		f := writeBundle(t, withFile, "anchor.json", &auditverify.ExternalAnchorBundle{HeadHash: "x", Signature: "y"})
		require.NoError(t, os.Chmod(f, 0o000))
		setAnchorDirs(t, withFile)
		_, err = runAL(t, e)
		require.Error(t, err, "an anchor that cannot be read is not treated as absent")
		assert.Contains(t, err.Error(), f)
		assert.Equal(t, 0, sealCount(t, e))
	})
}

// Test 3: files signed under another key version (a pre-rotate-kek epoch, a
// stale replica) and files that are not anchors are reported, never trusted
// and never a refusal: the plan proceeds on the database's certifications.
func TestAcceptLoss_AnchorDir_ForeignEpochOnly_NoteNotRefusal(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		alGapOnly(t, e)
		dir := t.TempDir()
		oldKey := bytes.Repeat([]byte{0x11}, 32)
		foreign := &auditverify.Checkpoint{ChainedEvents: 50, HeadID: 50, HeadHash: strings.Repeat("a", 64), KeyVersion: "v0"}
		writeBundle(t, dir, "anchor-old-epoch.json", &auditverify.ExternalAnchorBundle{ChainedEvents: 50, HeadID: 50,
			HeadHash: foreign.HeadHash, KeyVersion: "v0", Signature: auditverify.SignCheckpoint(foreign, oldKey)})
		require.NoError(t, os.WriteFile(filepath.Join(dir, "garbage.json"), []byte("{not json"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "README.txt"), []byte("not an anchor"), 0o600))

		acceptLossFlags(5)
		setAnchorDirs(t, dir)
		acceptLossConfirm = true
		out, err := runAL(t, e)
		require.NoError(t, err, "files that do not authenticate are a note, never a refusal")
		assert.Contains(t, out, "0 authenticate under the current key and seal list")
		assert.Contains(t, out, `1 signed under another key version`)
		assert.Contains(t, out, "garbage.json")
		assert.Contains(t, out, "does not parse")
		assert.Contains(t, out, "1 other entry ignored")
		assert.Contains(t, out, "certified before the loss: 10 events through #10 (signed checkpoint")
		assert.Equal(t, 1, sealCount(t, e))
	})
}

// Test 4: an anchor that authenticates under the current key but under a
// seal list the database does not hold (more seals, or another list of the
// same length; the bundle carries no binding, so an altered file reads the
// same) refuses the plan as a rollback of the database.
func TestAcceptLoss_AnchorDir_SealListNotHeld_RefusedAsRollback(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		alGapOnly(t, e)
		dir := t.TempDir()
		cp := &auditverify.Checkpoint{ChainedEvents: 12, HeadID: 13, HeadHash: strings.Repeat("b", 64), KeyVersion: "v1",
			Seals: 1, SealDigest: strings.Repeat("c", 64)}
		p := writeBundle(t, dir, "anchor-under-seal.json", &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents,
			HeadID: cp.HeadID, HeadHash: cp.HeadHash, KeyVersion: "v1", Signature: auditverify.SignCheckpoint(cp, acceptLossTestKey)})

		acceptLossFlags(5)
		setAnchorDirs(t, dir)
		acceptLossConfirm = true
		_, err := runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused)
		assert.Contains(t, err.Error(), p)
		assert.Contains(t, err.Error(), "rolled back")
		assert.Equal(t, 0, sealCount(t, e))
	})
}

// Test 5: one directory per replica, each passed with --anchor-dir: the
// newest anchor of all of them sets the reference. With only the older
// directory the reference is lower: a wider window, never a false refusal.
func TestAcceptLoss_AnchorDirs_TwoReplicaDirsNewestWins(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		ctx := context.Background()
		replicaA, replicaB := t.TempDir(), t.TempDir()
		st := e.open()
		c := alCore(st)
		alLogEvents(t, st, 10)
		old, _, err := c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		writeAnchor(t, st, replicaA, "anchor-a.json")
		var hw models.SystemMetadata
		require.NoError(t, e.db.Where(&models.SystemMetadata{Key: "audit_checkpoint_highwater"}).First(&hw).Error)
		alLogEvents(t, st, 3)
		cp, _, err := c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		newest := writeAnchor(t, st, replicaB, "anchor-b.json")
		require.NoError(t, e.db.Where("id > ?", old.ID).Delete(&models.AuditCheckpoint{}).Error)
		require.NoError(t, e.db.Model(&models.SystemMetadata{}).Where(&models.SystemMetadata{Key: "audit_checkpoint_highwater"}).Update("value", hw.Value).Error)
		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id >= ?", cp.HeadID-1).Error)
		require.NoError(t, e.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)

		acceptLossFlags(5)
		setAnchorDirs(t, replicaA)
		out, err := runAL(t, e)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was written", "only replica A's directory: a lower reference, not a refusal")
		assert.Contains(t, out, "certified before the loss: 10 events through #10")

		setAnchorDirs(t, replicaA, replicaB)
		_, err = runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused, "replica B's newer anchor counts")
		assert.Contains(t, err.Error(), newest)

		acceptLossBrokenIDs = []uint{5, cp.HeadID}
		out, err = runAL(t, e)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was written")
		assert.Contains(t, out, "anchors read from: "+replicaA+", "+replicaB)
		assert.Contains(t, out, fmt.Sprintf("certified before the loss: 13 events through #13 (anchor file %s)", newest))
	})
}

// anchorDirSnapshot is a directory's entries with their bytes and modes.
func anchorDirSnapshot(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, ent := range ents {
		fi, err := ent.Info()
		require.NoError(t, err)
		data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		require.NoError(t, err)
		out = append(out, fmt.Sprintf("%s %v %s %x", ent.Name(), fi.Mode(), fi.ModTime().UTC().Format(time.RFC3339Nano), data))
	}
	slices.Sort(out)
	return out
}

// Test 6 (requirement 4): accept-loss never writes, renames or removes a
// file in an anchor directory: the list, bytes, modes and times are the same
// after a plan, a refusal and a confirmed acceptance.
func TestAcceptLoss_AnchorDir_NeverWritesOrRemovesFiles(t *testing.T) {
	alDirRun(t, func(t *testing.T, e *alDirEnv) {
		dir := t.TempDir()
		_, cp := alRollback(t, e, dir)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "garbage.json"), []byte("{"), 0o600))
		before := anchorDirSnapshot(t, dir)
		require.Len(t, before, 2)

		acceptLossFlags(5)
		setAnchorDirs(t, dir)
		acceptLossConfirm = true
		_, err := runAL(t, e)
		require.ErrorIs(t, err, core.ErrAuditLossRefused)
		assert.Equal(t, before, anchorDirSnapshot(t, dir), "after a refusal")

		acceptLossConfirm = false
		acceptLossBrokenIDs = []uint{5, cp.HeadID}
		_, err = runAL(t, e)
		require.Error(t, err)
		assert.Equal(t, before, anchorDirSnapshot(t, dir), "after a plan")

		acceptLossConfirm = true
		_, err = runAL(t, e)
		require.NoError(t, err)
		assert.Equal(t, before, anchorDirSnapshot(t, dir), "after a confirmed acceptance")
		assert.Equal(t, 1, sealCount(t, e))
	})
}
