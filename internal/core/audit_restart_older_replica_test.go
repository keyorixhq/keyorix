// audit_restart_older_replica_test.go — AUDIT-V5-ROLLING-1 (#6027 F5, ADR-134
// §10.1): a replica still running a binary from before restart-chain, after
// `admin audit restart-chain --confirm`.
//
// That binary knows hash version 3 but not the restart record (seal v3) or the
// genesis row (hash version 4). It reads the restart record as malformed, and
// its first checkpoint or tick saves that as a seal-record discontinuity into
// the shared verification state. A discontinuity is sticky, so every replica,
// upgraded ones included, then reads BROKEN, and no verification clears it.
//
// The older binary is emulated the way #3708 emulates an older replica: by its
// exact stored effect, not a second build. While it runs, the restart record's
// payload says "v":4, which this binary's parser refuses with the same
// errAuditSealMalformed the pre-restart parser (v <= 2) returned for "v":3.
// The record is restored byte for byte before the upgraded replica runs.
//
// Both backends use independent connections to one database. SQLite is still
// one process; PostgreSQL is the multi-replica case.
package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	kxstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	sqlitedialect "github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// preRestartBinaryEpoch is the schema epoch of the binaries that know hash
// version 3 but not the segment restart (#5962 up to restart-chain).
const preRestartBinaryEpoch = 15

type olderReplicaVerdicts struct {
	started            bool
	checkpoint, tick   error
	oldStatus, oldWhy  string
	newStatus, newWhy  string
	stickyStatus       string
	discontinuityAudit int64
}

type olderReplicaBackend struct {
	name string
	// open returns the database for one process: path or pgDSN is what the
	// offline verifier reads, open a new independent connection per call.
	setup func(t *testing.T) (path, pgDSN string, open func() *gorm.DB)
}

var olderReplicaBackends = []olderReplicaBackend{
	{"sqlite", func(t *testing.T) (string, string, func() *gorm.DB) {
		path := filepath.Join(t.TempDir(), "audit.db")
		return path, "", func() *gorm.DB {
			db, err := gorm.Open(sqlitedialect.Open("file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"),
				&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
			require.NoError(t, err)
			t.Cleanup(func() {
				if s, err := db.DB(); err == nil {
					_ = s.Close()
				}
			})
			return db
		}
	}},
	{"postgres", func(t *testing.T) (string, string, func() *gorm.DB) {
		dsn := pgJobLockDSN(t)
		return "", dsn, func() *gorm.DB { return pgOpen(t, dsn) }
	}},
}

// runOlderReplicaAfterRestart: the upgraded binary migrates the database
// (which records its schema epoch and floor) and runs restart-chain; then the
// older binary starts if the recorded floor admits it (or always, when gate is
// false), runs a checkpoint, a tick and a verification; then an upgraded
// replica on a fresh connection verifies, ticks and runs a full verification.
func runOlderReplicaAfterRestart(t *testing.T, b olderReplicaBackend, gate bool) olderReplicaVerdicts {
	t.Helper()
	ctx := context.Background()
	path, pgDSN, open := b.setup(t)
	db := open()
	require.NoError(t, kxstorage.MigrateExisting(db))
	clk := &incrClock{t: time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)}
	replica := func(db *gorm.DB) *KeyorixCore {
		c := NewKeyorixCore(store.NewLocalStorage(db))
		c.now = clk.now
		c.SetAuditCheckpointKey(restartDiffKey, "v1")
		setAuditDeployment(c, restartDiffDep)
		c.SetAuditIncrementalVerification(24*time.Hour, 3)
		c.auditVerifyMinWidth = 1
		return c
	}
	f := &restartDiff{t: t, ctx: ctx, path: path, pgDSN: pgDSN, db: db, c: replica(db)}
	f.events(3)
	f.event(auditDeploymentBoundEvent, "audit trail bound to this deployment (deployment "+restartDiffDep+")")
	f.events(5)
	f.setMeta(auditDeploymentIDKey, restartDiffDep)
	_, _, err := f.c.WriteAuditCheckpointIncremental(ctx)
	require.NoError(t, err)
	f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
	line, _ := f.signedRestart(5)
	_, err = f.c.ApplyAuditSegmentRestart(ctx, line, f.writer())
	require.NoError(t, err)
	awaitOwnFullJob(t, f.c, startFullJobWhenFree(t, f.c))
	rep, err := f.c.AuditVerificationStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, AuditVerifyStatusRestarted, rep.Status, "precondition: the restart is complete: %s %s", rep.Reason, rep.NotProvenReason)

	var v olderReplicaVerdicts
	floor := recordedSchemaFloor(t, db)
	v.started = !gate || floor <= preRestartBinaryEpoch
	if v.started {
		restore := disguiseRestartRecord(t, db)
		old := replica(open())
		clk.advance()
		upgradedCore := f.c
		f.c = old
		f.events(2) // the older replica serves traffic
		f.c = upgradedCore
		_, _, v.checkpoint = old.WriteAuditCheckpointIncremental(ctx)
		clk.advance()
		_, v.tick = old.RunAuditVerificationTick(ctx)
		oldRep, err := old.AuditVerificationStatus(ctx)
		require.NoError(t, err)
		v.oldStatus, v.oldWhy = oldRep.Status, oldRep.Reason+" "+oldRep.NotProvenReason
		restore()
		t.Logf("verdict 1, older replica checkpoint: %v", v.checkpoint)
		t.Logf("verdict 1b, older replica tick: %v", v.tick)
		t.Logf("verdict 2, older replica verification: %s: %s", v.oldStatus, v.oldWhy)
	} else {
		t.Logf("older replica (schema epoch %d) refused to start: recorded floor %d", preRestartBinaryEpoch, floor)
	}

	upgraded := replica(open())
	newRep, err := upgraded.AuditVerificationStatus(ctx)
	require.NoError(t, err)
	v.newStatus, v.newWhy = newRep.Status, newRep.Reason+" "+newRep.NotProvenReason
	t.Logf("verdict 3, upgraded replica verification: %s: %s", v.newStatus, v.newWhy)

	clk.advance()
	if _, err := upgraded.RunAuditVerificationTick(ctx); err != nil {
		require.ErrorIs(t, err, ErrAuditCheckpointRefused)
	}
	awaitOwnFullJob(t, upgraded, startFullJobWhenFree(t, upgraded))
	sticky, err := upgraded.AuditVerificationStatus(ctx)
	require.NoError(t, err)
	v.stickyStatus = sticky.Status
	v.discontinuityAudit = countEvents(t, db, fcDiscontinuityEvent)
	t.Logf("after a tick and a full verification on the upgraded replica: %s: %s; discontinuity events: %d",
		sticky.Status, sticky.Reason, v.discontinuityAudit)
	return v
}

// recordedSchemaFloor is the compatibility floor the migration recorded. An
// older binary refuses to start when it is above that binary's epoch
// (INV-STORAGE-04, TestSchemaEpochFloor_RefusesOutsideSupportedRange).
func recordedSchemaFloor(t *testing.T, db *gorm.DB) int {
	t.Helper()
	var m models.SystemMetadata
	require.NoError(t, db.Where("key = ?", "schema_min_compatible_epoch").First(&m).Error)
	n, err := strconv.Atoi(m.Value)
	require.NoError(t, err)
	return n
}

// disguiseRestartRecord re-encodes every restart record (v 3) as v 4, which
// this binary refuses exactly as the pre-restart binary refused v 3; restore
// writes the stored row back unchanged.
func disguiseRestartRecord(t *testing.T, db *gorm.DB) (restore func()) {
	t.Helper()
	var m models.SystemMetadata
	require.NoError(t, db.Where("key = ?", auditSealsKey).First(&m).Error)
	orig := m.Value
	lines := strings.Split(orig, "\n")
	disguised := 0
	for i, line := range lines {
		parts := strings.Split(line, auditVerifyStateSep)
		require.Len(t, parts, 4)
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		var rec map[string]any
		require.NoError(t, json.Unmarshal(payload, &rec))
		if rec["v"] != float64(3) {
			continue
		}
		rec["v"] = 4
		payload, err = json.Marshal(rec)
		require.NoError(t, err)
		parts[1] = base64.RawURLEncoding.EncodeToString(payload)
		lines[i] = strings.Join(parts, auditVerifyStateSep)
		disguised++
	}
	require.Equal(t, 1, disguised, "the restart wrote one restart record")
	require.NoError(t, db.Model(&models.SystemMetadata{}).Where("key = ?", auditSealsKey).Update("value", strings.Join(lines, "\n")).Error)
	return func() {
		require.NoError(t, db.Model(&models.SystemMetadata{}).Where("key = ?", auditSealsKey).Update("value", orig).Error)
	}
}

// TestRestartChain_OlderReplicaPoisonsSharedState is the claim of #6027 F5
// with no start gate: a pre-restart replica that runs after restart-chain
// refuses checkpoints, reads BROKEN, and records a sticky seal discontinuity
// that makes the upgraded replica read BROKEN too, through a full
// verification. This is why that binary must not start (next test).
func TestRestartChain_OlderReplicaPoisonsSharedState(t *testing.T) {
	t.Parallel()
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			v := runOlderReplicaAfterRestart(t, b, false)
			require.ErrorIs(t, v.checkpoint, ErrAuditCheckpointRefused, "verdict 1: the older replica refuses the checkpoint")
			assert.Equal(t, AuditVerifyStatusBroken, v.oldStatus, "verdict 2: the older replica reads BROKEN")
			assert.Contains(t, v.oldWhy, "the audit seal record cannot be trusted")
			assert.Equal(t, AuditVerifyStatusBroken, v.newStatus, "verdict 3: the upgraded replica reads BROKEN from the shared state")
			assert.Contains(t, v.newWhy, fcDiscontinuityText)
			assert.Contains(t, v.newWhy, auditDiscSeal)
			assert.Equal(t, AuditVerifyStatusBroken, v.stickyStatus, "a full verification does not clear it")
			assert.Positive(t, v.discontinuityAudit)
		})
	}
}

// TestRestartChain_OlderReplicaCannotStartAfterRestart: the schema-epoch
// floor a restart-chain binary records refuses the pre-restart binary at
// start, so the shared state stays RESTARTED.
func TestRestartChain_OlderReplicaCannotStartAfterRestart(t *testing.T) {
	t.Parallel()
	for _, b := range olderReplicaBackends {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			v := runOlderReplicaAfterRestart(t, b, true)
			assert.False(t, v.started, "a schema-epoch %d binary must refuse to start after restart-chain", preRestartBinaryEpoch)
			assert.Equal(t, AuditVerifyStatusRestarted, v.newStatus, "the upgraded replica reads RESTARTED: %s", v.newWhy)
			assert.Equal(t, AuditVerifyStatusRestarted, v.stickyStatus)
			assert.Zero(t, v.discontinuityAudit, "no discontinuity is recorded")
		})
	}
}
