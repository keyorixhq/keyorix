// wire_audit_witness_start_test.go: the server compares the SQLite database
// with its high-water witness file while it wires the witness path, before it
// serves anything. A database that came back behind the witness reads broken
// from the start instead of at the next checkpoint write, a schedule interval
// later.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// witnessStartHost is one SQLite deployment on disk, started and stopped
// like the server: storage from the factory, then the witness wiring step.
type witnessStartHost struct {
	t   *testing.T
	cfg *config.Config
	st  corestorage.Storage
	c   *core.KeyorixCore
}

func newWitnessStartHost(t *testing.T) *witnessStartHost {
	cfg := &config.Config{Storage: config.StorageConfig{Type: "local", Database: config.DatabaseConfig{Path: filepath.Join(t.TempDir(), "keyorix.db")}}}
	h := &witnessStartHost{t: t, cfg: cfg}
	h.start()
	return h
}

func (h *witnessStartHost) start() {
	h.t.Helper()
	st, err := appstorage.NewStorageFactory().CreateStorage(h.cfg)
	require.NoError(h.t, err)
	h.st = st
	h.c = core.NewKeyorixCore(st)
	h.c.SetAuditCheckpointKey([]byte("wire-witness-start-test-key-32by"), "v1")
	h.c.SeedAuditWatermark(context.Background())
	require.NoError(h.t, wireAuditHighWaterWitness(&coreWiring{cfg: h.cfg, core: h.c, store: st}))
	h.c.SetAuditIncrementalVerification(24*time.Hour, 1)
}

func (h *witnessStartHost) stop() {
	h.t.Helper()
	closer, ok := h.st.(interface{ Close() error })
	require.True(h.t, ok)
	require.NoError(h.t, closer.Close())
}

// certify logs n events and writes a checkpoint, which mirrors the mark into
// the witness.
func (h *witnessStartHost) certify(n int) {
	h.t.Helper()
	ctx := context.Background()
	ok := true
	for i := range n {
		require.NoError(h.t, h.st.LogAuditEvent(ctx, &models.AuditEvent{
			EventType: "secret.read", Description: fmt.Sprintf("event %d", i), Success: &ok,
			EventTime: time.Now().UTC(), ActorType: "user",
		}))
	}
	_, _, err := h.c.WriteAuditCheckpoint(ctx)
	require.NoError(h.t, err)
}

func (h *witnessStartHost) status() string {
	h.t.Helper()
	r, err := h.c.VerifyAuditChainIncremental(context.Background())
	require.NoError(h.t, err)
	return r.Status
}

// rollBackDatabase stops the server with the witness ahead of an older copy
// of the database and starts it again: the state a copy put back leaves, and
// the state committed transactions dropped from a damaged write-ahead log
// leave.
func rollBackDatabase(t *testing.T, h *witnessStartHost, disabledAtRestart bool) {
	t.Helper()
	db := h.cfg.Storage.Database.Path
	h.certify(6)
	h.stop()
	old, err := os.ReadFile(db) // #nosec G304 -- test temp dir
	require.NoError(t, err)
	h.start()
	h.certify(4)
	h.stop()
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(db + suffix); err != nil {
			require.ErrorIs(t, err, os.ErrNotExist)
		}
	}
	require.NoError(t, os.WriteFile(db, old, 0o600))
	h.cfg.AuditCheckpoints.Disabled = disabledAtRestart
	h.start()
}

func TestWireAuditHighWaterWitness_DatabaseBehindWitnessReadsBrokenAtStart(t *testing.T) {
	h := newWitnessStartHost(t)
	rollBackDatabase(t, h, false)
	require.Equal(t, core.AuditVerifyStatusBroken, h.status(), "the start recorded the witness refusal")
	h.stop()
}

// Controls: a plain restart with the database equal to its witness records
// nothing, and with checkpoints disabled there is no checkpoint write whose
// comparison the start could repeat, so a rolled-back database is not
// compared at start either (as before).
func TestWireAuditHighWaterWitness_NoFailureWithoutRollbackOrWhenDisabled(t *testing.T) {
	h := newWitnessStartHost(t)
	h.certify(6)
	h.stop()
	h.start()
	require.NotEqual(t, core.AuditVerifyStatusBroken, h.status())
	h.stop()

	d := newWitnessStartHost(t)
	rollBackDatabase(t, d, true)
	r, err := d.c.VerifyAuditChainIncremental(context.Background())
	require.NoError(t, err)
	require.NotEqual(t, core.AuditVerifyStatusBroken, r.Status, "%s / %s", r.Reason, r.NotProvenReason)
	d.stop()
}
