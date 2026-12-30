package core

// TestDifferential_RestartSeal: the online walk (walkRestartedChain,
// CommitAuditClosedSegment) and the offline verifier (internal/auditverify,
// restart.go) read the same restarted databases to the same verdict:
// RESTARTED (online: Valid, status restarted, never valid) for an intact
// restart, BROKEN for every tamper. No command writes a restart yet
// (AUDIT-RESTART-CMD-1), so each fixture is written by hand the way
// internal/auditverify/restart_test.go writes it: the record signed under the
// seal MAC, the genesis row inserted directly with its derived prev_hash and
// version 4 entry_hash, later rows through the store's append, checkpoints
// signed with auditverify's signer under the deployment-bound seal binding.
// The deployment id is set on the core directly (setAuditDeployment): the
// server does not mint or load one yet (DEPLOYBIND-2).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const (
	restartDiffDep  = "dep-A"
	restartDiffPlan = "1111111111111111111111111111111111111111111111111111111111111111"
	restartDiffEvid = "2222222222222222222222222222222222222222222222222222222222222222"
)

var restartDiffKey = []byte("restart-differential-key-32bytes")

type restartDiff struct {
	t       *testing.T
	ctx     context.Context
	path    string
	db      *gorm.DB
	c       *KeyorixCore
	lines   []string
	digests []string
	// pgDSN, when set, is the PostgreSQL database the offline verifier reads
	// instead of the SQLite file at path.
	pgDSN string
	// at, when set, is the event_time of the events written next (default
	// 2026-12-20 09:00 UTC).
	at time.Time
}

// newRestartDiff binds a trail to restartDiffDep: ids 1..3 events, #4 the
// marker, then n more events.
func newRestartDiff(t *testing.T, n int) *restartDiff {
	t.Helper()
	return newRestartDiffOn(t, olderReplicaBackends[0], n)
}

// newRestartDiffOn is newRestartDiff on backend b (olderReplicaBackends: the
// SQLite file, or an isolated PostgreSQL database, skipped without
// KEYORIX_TEST_PG_DSN). The offline verifier reads the same database.
func newRestartDiffOn(t *testing.T, b olderReplicaBackend, n int) *restartDiff {
	t.Helper()
	path, pgDSN, open := b.setup(t)
	db := open()
	require.NoError(t, db.AutoMigrate(&models.AuditEvent{}, &models.AuditCheckpoint{}, &models.SystemMetadata{}, &models.LegalHold{}))
	c := NewKeyorixCore(store.NewLocalStorage(db))
	c.SetAuditCheckpointKey(restartDiffKey, "v1")
	setAuditDeployment(c, restartDiffDep)
	f := &restartDiff{t: t, ctx: context.Background(), path: path, pgDSN: pgDSN, db: db, c: c}
	f.events(3)
	f.event(auditDeploymentBoundEvent, "audit trail bound to this deployment (deployment "+restartDiffDep+")")
	f.events(n)
	f.setMeta(auditDeploymentIDKey, restartDiffDep)
	return f
}

func (f *restartDiff) event(typ, desc string) {
	f.t.Helper()
	tr := true
	at := f.at
	if at.IsZero() {
		at = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	}
	require.NoError(f.t, f.c.storage.LogAuditEvent(f.ctx, &models.AuditEvent{EventType: typ, Description: desc, Success: &tr,
		EventTime: at, ActorType: "user"}))
}

func (f *restartDiff) events(n int) {
	for i := range n {
		f.event("secret.read", fmt.Sprintf("event %d", i))
	}
}

func (f *restartDiff) setMeta(key, val string) {
	f.t.Helper()
	require.NoError(f.t, f.db.Save(&models.SystemMetadata{Key: key, Value: val}).Error)
}

func (f *restartDiff) exec(sql string, args ...any) {
	f.t.Helper()
	require.NoError(f.t, f.db.Exec(sql, args...).Error)
}

func (f *restartDiff) offlineDB() *auditverify.DB {
	f.t.Helper()
	open := func() (*auditverify.DB, error) { return auditverify.OpenSQLiteReadOnly(f.path) }
	if f.pgDSN != "" {
		open = func() (*auditverify.DB, error) { return auditverify.OpenPostgres(f.pgDSN) }
	}
	db, err := open()
	require.NoError(f.t, err)
	f.t.Cleanup(func() { _ = db.Close() })
	return db
}

func (f *restartDiff) rows(from, through uint64) []*auditverify.AuditEventRow {
	f.t.Helper()
	batch, err := f.offlineDB().StreamAuditEvents(f.ctx, from-1, 10000)
	require.NoError(f.t, err)
	var out []*auditverify.AuditEventRow
	for _, r := range batch {
		if r.ID <= through {
			out = append(out, r)
		}
	}
	return out
}

func (f *restartDiff) head() uint64 {
	f.t.Helper()
	_, head, _, _, _, err := f.offlineDB().EventRange(f.ctx)
	require.NoError(f.t, err)
	return head
}

func (f *restartDiff) entryHash(id uint64) string {
	f.t.Helper()
	r := f.rows(id, id)
	require.Len(f.t, r, 1)
	return r[0].EntryHash
}

// restart closes from..tail (fromHash: the chain's genesis constant for
// segment 1, else the derived prev_hash of the segment's genesis row) with
// breaks, stores the record signed under the checkpoint key, inserts the
// genesis row and returns its id. edit changes the record before signing.
func (f *restartDiff) restart(from, tail uint64, fromHash string, breaks []auditverify.SegmentBreak, count int64, edit func(*auditverify.Seal)) uint64 {
	f.t.Helper()
	rows := f.rows(from, tail)
	require.NotEmpty(f.t, rows)
	closed := &auditverify.ClosedSegment{From: auditverify.SegmentRow{ID: from, Hash: fromHash},
		Tail: auditverify.SegmentRow{ID: rows[len(rows)-1].ID, EntryHash: rows[len(rows)-1].EntryHash},
		Rows: int64(len(rows)), RowsDigest: auditverify.RowsDigest(rows), Breaks: breaks, BreakCount: count}
	s := &auditverify.Seal{V: 3, Seq: len(f.lines) + 1, At: time.Date(2026, 12, 20, 10, 15, 2, 0, time.UTC),
		Operator: "ops", OSUser: "root", Reason: "row changed, no original", Evidence: restartDiffEvid,
		Kind: auditverify.SealKindRestart, Approver: "sec"}
	if n := len(f.digests); n > 0 {
		s.Prev = f.digests[n-1]
	}
	s.DeploymentID, s.Host, s.RecoveryKeyGeneration, s.Plan = restartDiffDep, "host1", 1, restartDiffPlan
	s.Segment, s.Canon, s.Closed, s.RollbackCheck = len(f.lines)+2, auditverify.CanonVersion, closed, "none"
	if edit != nil {
		edit(s)
	}
	payload, err := json.Marshal(s)
	require.NoError(f.t, err)
	mac := hmac.New(sha256.New, restartDiffKey)
	mac.Write([]byte("auditseal-v1\x00v1\x00"))
	mac.Write(payload)
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	f.lines = append(f.lines, "aseal-v1\x1f"+base64.RawURLEncoding.EncodeToString(payload)+"\x1fv1\x1f"+hex.EncodeToString(mac.Sum(nil)))
	f.digests = append(f.digests, digest)
	f.setMeta(auditSealsKey, strings.Join(f.lines, "\n"))

	tr := true
	v := int16(auditverify.HashVersionGenesis)
	prev := auditverify.GenesisPrevHash(s.DeploymentID, s.Segment, digest)
	row := &models.AuditEvent{EventType: auditGenesisEventTypeForTest, Success: &tr, ActorType: "system",
		Description: fmt.Sprintf("audit chain restarted: segment %d opened (record %s)", s.Segment, digest),
		EventTime:   time.Date(2026, 12, 20, 10, 15, 3, 0, time.UTC), PrevHash: prev, EntryHash: "pending", HashVersion: &v}
	require.NoError(f.t, f.db.Create(row).Error)
	got := f.rows(uint64(row.ID), uint64(row.ID))
	require.Len(f.t, got, 1)
	require.NoError(f.t, f.db.Model(&models.AuditEvent{}).Where("id = ?", row.ID).
		Update("entry_hash", auditverify.ComputeGenesisEntryHash(got[0], prev, s.Segment, digest)).Error)
	return uint64(row.ID)
}

const auditGenesisEventTypeForTest = "system.audit_chain_restarted"

// certify signs a checkpoint and high-water mark of the head now, bound to the
// seal row as it stands and to the deployment, and saves the verification
// state under the seal row.
func (f *restartDiff) certify(chained int64) {
	f.t.Helper()
	head := f.head()
	hash, _, err := f.offlineDB().AuditEntryHashByID(f.ctx, head)
	require.NoError(f.t, err)
	cp := &auditverify.Checkpoint{ChainedEvents: chained, HeadID: head, HeadHash: hash, KeyVersion: "v1", DeploymentID: restartDiffDep}
	if n := len(f.digests); n > 0 {
		cp.Seals, cp.SealDigest = n, f.digests[n-1]
	}
	cp.Signature = auditverify.SignCheckpoint(cp, restartDiffKey)
	row := &models.AuditCheckpoint{ChainedEvents: cp.ChainedEvents, HeadID: uint(head), HeadHash: hash, KeyVersion: "v1", Signature: cp.Signature}
	require.NoError(f.t, f.db.Create(row).Error)
	f.setMeta(auditHighWaterKey, auditverify.EncodeHighWater(cp, cp.Signature))
	// The verification state under every seal, as a restart's step 4 saves
	// it: without it the newest restart reads unfinished (ADR-134 §4.4 S2).
	var accepted []AuditSealAccepted
	for _, d := range f.digests {
		accepted = append(accepted, AuditSealAccepted{What: "walk", Kind: auditSealKindRestart, Reason: "closed by a restart (record " + d + ")"})
	}
	require.NoError(f.t, f.c.saveSealedAuditVerifyState(f.ctx, len(f.lines), accepted, row))
}

// agree runs both verifiers and asserts they reach want.
func (f *restartDiff) agree(want auditverify.Verdict) (*auditverify.Result, *AuditVerifyReport) {
	f.t.Helper()
	r, err := auditverify.Verify(f.ctx, f.offlineDB(), auditverify.Options{CheckpointKey: restartDiffKey})
	require.NoError(f.t, err)
	require.Equal(f.t, want, r.Verdict, "offline: %s", r.Reason)
	v, err := f.c.VerifyAuditChain(f.ctx)
	require.NoError(f.t, err)
	rep := fullAuditVerifyReport(v)
	switch want {
	case auditverify.VerdictRestarted:
		require.True(f.t, v.Valid, "online walk: %s", v.Reason)
		assert.Equal(f.t, "restarted", rep.Status) // AuditVerifyStatusRestarted; the literal keeps this file building at the base (red proof)
		assert.False(f.t, rep.Valid, "a restarted chain is never valid")
		assert.Equal(f.t, r.ChainedEvents, v.ChainedEvents, "chained events: closed rows plus the current segment")
		assert.Positive(f.t, v.Seals)
		assert.Contains(f.t, rep.StateReason, "the audit chain was restarted")
		assert.Equal(f.t, 7, r.ExitCode())
	case auditverify.VerdictBroken:
		assert.False(f.t, v.Valid, "online must read broken too (offline: %s)", r.Reason)
		assert.Equal(f.t, AuditVerifyStatusBroken, rep.Status)
		f.t.Logf("online: %s | offline: %s", v.Reason, r.Reason)
	}
	return r, rep
}

// modifiedRestart is ADR-134 §6.3's base case: row 5 changed with no
// original, segment 1 (#1..#9) closed with that break, the genesis #10,
// events #11..#12, the head certified.
func modifiedRestart(t *testing.T) *restartDiff {
	f := newRestartDiff(t, 5)
	f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
	g := f.restart(1, 9, auditverify.GenesisHash, []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: f.entryHash(5)}}, 1, nil)
	require.Equal(t, uint64(10), g)
	f.events(2)
	f.certify(12)
	return f
}

func TestDifferential_RestartSeal(t *testing.T) {
	t.Run("restarted", func(t *testing.T) {
		f := modifiedRestart(t)
		r, _ := f.agree(auditverify.VerdictRestarted)
		assert.Equal(t, int64(12), r.ChainedEvents)
	})
	t.Run("two restarts", func(t *testing.T) {
		f := modifiedRestart(t)
		f.exec("UPDATE audit_events SET description = ? WHERE id = 11", "forged again")
		f.restart(10, 12, auditverify.GenesisPrevHash(restartDiffDep, 2, f.digests[0]),
			[]auditverify.SegmentBreak{{ID: 11, Kind: auditverify.BreakModified, EntryHash: f.entryHash(11)}}, 1, nil)
		f.events(1)
		f.certify(12 + 2)
		f.agree(auditverify.VerdictRestarted)
	})
	// ADR §4.4 step 2: a checkpoint signed right after the restart has the
	// genesis row as its head; the walk from it accepts that row as its seed.
	t.Run("tail walk from the restart's own checkpoint", func(t *testing.T) {
		f := newRestartDiff(t, 5)
		f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		f.restart(1, 9, auditverify.GenesisHash, []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: f.entryHash(5)}}, 1, nil)
		f.certify(10)
		f.events(2)
		f.agree(auditverify.VerdictRestarted)
		tail, err := f.c.auditTailCheck(f.ctx, 100, false)
		require.NoError(t, err)
		require.NotNil(t, tail.base, "the restart's checkpoint authenticates")
		assert.Equal(t, uint(10), tail.base.HeadID)
		require.True(t, tail.v.Valid, tail.v.Reason)
		assert.Equal(t, uint(12), tail.v.HeadID)
	})
	t.Run("seed inside a closed segment broken", func(t *testing.T) {
		f := modifiedRestart(t)
		v, err := f.c.walkAuditChain(f.ctx, corestorage.AuditChainSegment{AfterID: 7, SeedHash: f.entryHash(7)})
		require.NoError(t, err)
		assert.False(t, v.Valid)
		assert.Contains(t, v.Reason, "only a full verification reads closed segments")
	})

	tampers := []struct {
		name  string
		apply func(f *restartDiff)
	}{
		{"closed row edited", func(f *restartDiff) { f.exec("UPDATE audit_events SET description = ? WHERE id = 3", "x") }},
		{"closed row unhashed column edited", func(f *restartDiff) { f.exec("UPDATE audit_events SET ip_address = ? WHERE id = 6", "10.9.9.9") }},
		{"broken row rewritten again", func(f *restartDiff) { f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged twice") }},
		{"closed row deleted", func(f *restartDiff) { f.exec("DELETE FROM audit_events WHERE id = 7") }},
		{"closed tail deleted", func(f *restartDiff) { f.exec("DELETE FROM audit_events WHERE id = 9") }},
		{"genesis row edited", func(f *restartDiff) { f.exec("UPDATE audit_events SET description = ? WHERE id = 10", "x") }},
		{"genesis row deleted", func(f *restartDiff) { f.exec("DELETE FROM audit_events WHERE id = 10") }},
		{"genesis downgraded to v3", func(f *restartDiff) { f.exec("UPDATE audit_events SET hash_version = 3 WHERE id = 10") }},
		{"current row edited", func(f *restartDiff) { f.exec("UPDATE audit_events SET description = ? WHERE id = 11", "x") }},
		{"restart record removed", func(f *restartDiff) { f.setMeta(auditSealsKey, "") }},
	}
	for _, tc := range tampers {
		t.Run(tc.name, func(t *testing.T) {
			f := modifiedRestart(t)
			tc.apply(f)
			f.agree(auditverify.VerdictBroken)
		})
	}
	t.Run("record of another deployment", func(t *testing.T) {
		f := newRestartDiff(t, 5)
		f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		f.restart(1, 9, auditverify.GenesisHash, []auditverify.SegmentBreak{{ID: 5, Kind: auditverify.BreakModified, EntryHash: f.entryHash(5)}}, 1,
			func(s *auditverify.Seal) { s.DeploymentID = "dep-B" })
		f.events(2)
		f.certify(12)
		f.agree(auditverify.VerdictBroken)
	})
	t.Run("break list omits the modified row", func(t *testing.T) {
		f := newRestartDiff(t, 5)
		f.exec("UPDATE audit_events SET description = ? WHERE id = 5", "forged")
		f.restart(1, 9, auditverify.GenesisHash, nil, 0, nil)
		f.events(2)
		f.certify(12)
		f.agree(auditverify.VerdictBroken)
	})
}
