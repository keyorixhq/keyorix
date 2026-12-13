package auditverify_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// witnessCopyFixture is a file-backed deployment whose server keeps the host
// witness beside the database: 10 events are certified, the database file is
// copied, then 4 more are certified, so the witness certifies 14 and the copy
// only 10 (129-C11).
type witnessCopyFixture struct {
	*diffFixture
	witness, copyPath string
}

func newWitnessCopyFixture(t *testing.T) *witnessCopyFixture {
	t.Helper()
	f := &witnessCopyFixture{diffFixture: newDiffFixture(t)}
	f.witness = auditverify.WitnessPath(f.path)
	f.core.SetAuditHighWaterWitnessPath(f.witness)
	f.logEvents(10, 2*time.Hour)
	_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	f.copyPath = filepath.Join(t.TempDir(), "copy.db")
	f.exec("VACUUM INTO ?", f.copyPath)
	f.logEvents(4, time.Hour)
	_, _, err = f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	w, _, found, err := auditverify.ReadWitness(f.witness)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, int64(14), w.ChainedEvents)
	return f
}

func (f *witnessCopyFixture) verify(path string, opts auditverify.Options) *auditverify.Result {
	f.t.Helper()
	db, err := auditverify.OpenSQLiteReadOnly(path)
	require.NoError(f.t, err)
	f.t.Cleanup(func() { _ = db.Close() })
	got, err := auditverify.Verify(f.ctx, db, opts)
	require.NoError(f.t, err)
	return got
}

func (f *witnessCopyFixture) withWitness() auditverify.Options {
	return auditverify.Options{CheckpointKey: fixedCheckpointKey, WitnessPath: f.witness}
}

// The copy is self-consistent: without the witness it verifies VALID (the
// R5 gap); against the host's witness it is BROKEN. The live database with
// the same witness stays VALID.
func TestVerifyWitness_OlderCopyIsBroken(t *testing.T) {
	t.Parallel()
	f := newWitnessCopyFixture(t)
	bare := f.verify(f.copyPath, auditverify.Options{CheckpointKey: fixedCheckpointKey})
	require.Equal(t, auditverify.VerdictValid, bare.Verdict, "precondition: the copy alone reads valid: %s", bare.Reason)

	got := f.verify(f.copyPath, f.withWitness())
	assert.Equal(t, auditverify.VerdictBroken, got.Verdict)
	assert.Contains(t, got.Reason, "older copy")
	assert.Contains(t, got.Reason, "certifies 14 events")

	live := f.verify(f.path, f.withWitness())
	assert.Equal(t, auditverify.VerdictValid, live.Verdict, live.Reason)
}

// R6: the copy grew past the count the witness certifies; the witness's head
// row now holds another event.
func TestVerifyWitness_CopyThatGrewAgainIsBroken(t *testing.T) {
	t.Parallel()
	f := newWitnessCopyFixture(t)
	db, err := gorm.Open(sqlitedialect.Open(f.copyPath), &gorm.Config{})
	require.NoError(t, err)
	local := store.NewLocalStorage(db)
	tr := true
	for i := range 6 {
		require.NoError(t, local.LogAuditEvent(f.ctx, &models.AuditEvent{
			EventType: "secret.write", Description: fmt.Sprintf("after the rollback %d", i), Success: &tr,
			EventTime: time.Now().UTC().Truncate(time.Second), ActorType: "user",
		}))
	}
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	bare := f.verify(f.copyPath, auditverify.Options{CheckpointKey: fixedCheckpointKey})
	require.Equal(t, auditverify.VerdictValid, bare.Verdict, "precondition: 16 events, the copy alone reads valid: %s", bare.Reason)
	got := f.verify(f.copyPath, f.withWitness())
	assert.Equal(t, auditverify.VerdictBroken, got.Verdict)
	assert.Contains(t, got.Reason, "has another hash")
}

// A witness that does not authenticate under the key is INDETERMINATE, not a
// verdict either way; a missing one, or a run without a key, checks nothing.
func TestVerifyWitness_UnauthenticatedMissingOrNoKey(t *testing.T) {
	t.Parallel()
	f := newWitnessCopyFixture(t)

	noKey := f.verify(f.copyPath, auditverify.Options{WitnessPath: f.witness})
	assert.NotEqual(t, auditverify.VerdictBroken, noKey.Verdict, "no key: the witness cannot be authenticated, nothing is compared")

	wrongKey := f.withWitness()
	cp, _, _, err := auditverify.ReadWitness(f.witness)
	require.NoError(t, err)
	forged := filepath.Join(t.TempDir(), "forged-witness")
	require.NoError(t, os.WriteFile(forged, []byte(fmt.Sprintf("v1\x1f%d\x1f%d\x1f%s\x1f%s\x1f%s", cp.ChainedEvents+100, cp.HeadID, cp.HeadHash, cp.KeyVersion, "00")), 0o600))
	wrongKey.WitnessPath = forged
	got := f.verify(f.path, wrongKey)
	assert.Equal(t, auditverify.VerdictIndeterminate, got.Verdict)
	assert.Contains(t, got.Reason, "does not verify")

	missing := f.withWitness()
	missing.WitnessPath = filepath.Join(t.TempDir(), "absent")
	assert.Equal(t, auditverify.VerdictValid, f.verify(f.copyPath, missing).Verdict)
}
