package auditverify_test

// A checkpoint key exported before rotate-kek, handed to verify-audit after it
// (#4922): INDETERMINATE with ReasonCodeCheckpointKeySuperseded, exit 2, never
// the tamper verdict. A modified high-water mark under the right key stays
// BROKEN, and so does every case where the records do not prove the supplied
// key was replaced. Same cases on SQLite and on Postgres.

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// staleKeyRig is the part of diffFixture / pgFixture these cases need.
type staleKeyRig struct {
	t         *testing.T
	ctx       context.Context
	db        *gorm.DB
	local     *store.LocalStorage
	core      *core.KeyorixCore
	open      func() *auditverify.DB
	logEvents func(n int, age time.Duration)
}

func sqliteStaleKeyRig(t *testing.T) *staleKeyRig {
	f := newDiffFixture(t)
	return &staleKeyRig{t: t, ctx: f.ctx, db: f.db, local: f.local, core: f.core, open: f.openIndependent, logEvents: f.logEvents}
}

func pgStaleKeyRig(t *testing.T) *staleKeyRig {
	f := newPGFixture(t)
	return &staleKeyRig{t: t, ctx: f.ctx, db: f.db, local: f.local, core: f.core, open: f.openIndependent, logEvents: f.logEvents}
}

// certify writes a certified v1 chain.
func (r *staleKeyRig) certify() {
	r.t.Helper()
	r.logEvents(6, time.Hour)
	_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
	require.NoError(r.t, err)
}

// rotate moves the chain to key/version the way rotate-kek does: prepare on
// the current process, complete on one holding the new key.
func (r *staleKeyRig) rotate(key []byte, version string) {
	r.t.Helper()
	require.NoError(r.t, r.core.PrepareAuditKeyTransition(r.ctx, key, version))
	c := core.NewKeyorixCore(r.local)
	c.SetAuditCheckpointKey(key, version)
	done, err := c.CompleteAuditKeyTransition(r.ctx)
	require.NoError(r.t, err)
	require.True(r.t, done)
	r.core = c
	r.logEvents(2, 0)
}

func (r *staleKeyRig) verify(key []byte) *auditverify.Result {
	r.t.Helper()
	db := r.open()
	res, err := auditverify.Verify(r.ctx, db, auditverify.Options{CheckpointKey: key})
	_ = db.Close() // release the pool now, not at subtest end (Postgres max_connections)
	require.NoError(r.t, err)
	return res
}

func (r *staleKeyRig) metadata(key string) string {
	r.t.Helper()
	var row models.SystemMetadata
	require.NoError(r.t, r.db.Where(&models.SystemMetadata{Key: key}).First(&row).Error)
	return row.Value
}

func (r *staleKeyRig) setMetadata(key, val string) {
	r.t.Helper()
	require.NoError(r.t, r.db.Exec(`UPDATE system_metadata SET value = ? WHERE key = ?`, val, key).Error)
}

// editHighWater rewrites one field of the v1 high-water mark (1 chained
// events, 4 key version) without re-signing it.
func (r *staleKeyRig) editHighWater(field int, val string) {
	r.t.Helper()
	parts := strings.Split(r.metadata("audit_checkpoint_highwater"), "\x1f")
	require.Len(r.t, parts, 6, "fixture: a v1 high-water mark")
	parts[field] = val
	r.setMetadata("audit_checkpoint_highwater", strings.Join(parts, "\x1f"))
}

// zeroLatestCheckpointSig overwrites the newest checkpoint's signature: a
// DB-only actor cannot sign, only break a signature.
func (r *staleKeyRig) zeroLatestCheckpointSig() {
	r.t.Helper()
	require.NoError(r.t, r.db.Exec(`UPDATE audit_checkpoints SET signature = ? WHERE id = (SELECT MAX(id) FROM audit_checkpoints)`,
		strings.Repeat("0", 64)).Error)
}

// appendJunkCheckpoint adds an unsigned checkpoint row claiming version.
func (r *staleKeyRig) appendJunkCheckpoint(version string) {
	r.t.Helper()
	require.NoError(r.t, r.db.Create(&models.AuditCheckpoint{ChainedEvents: 1, HeadID: 1, HeadHash: "junk", KeyVersion: version,
		Signature: strings.Repeat("0", 64)}).Error)
}

// lastEventID is the id of the newest audit event.
func (r *staleKeyRig) lastEventID() uint {
	r.t.Helper()
	var ev models.AuditEvent
	require.NoError(r.t, r.db.Order("id DESC").First(&ev).Error)
	return ev.ID
}

// truncateTail deletes every audit event after the second one.
func (r *staleKeyRig) truncateTail() {
	r.t.Helper()
	require.NoError(r.t, r.db.Exec(`DELETE FROM audit_events WHERE id > (SELECT MIN(id) + 1 FROM audit_events)`).Error)
}

func assertBrokenNotSuperseded(t *testing.T, res *auditverify.Result) {
	t.Helper()
	assert.Equal(t, auditverify.VerdictBroken, res.Verdict, res.Reason)
	assert.NotEqual(t, auditverify.ReasonCodeCheckpointKeySuperseded, res.ReasonCode)
	assert.Equal(t, 1, res.ExitCode())
}

func runStaleKeyCases(t *testing.T, newRig func(*testing.T) *staleKeyRig) {
	t.Run("stale key after rotate-kek is INDETERMINATE, not BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		res := r.verify(fixedCheckpointKey)
		assert.Equal(t, auditverify.VerdictIndeterminate, res.Verdict, res.Reason)
		assert.Equal(t, auditverify.ReasonCodeCheckpointKeySuperseded, res.ReasonCode)
		assert.Equal(t, 2, res.ExitCode(), "never 0: a stale key verified nothing current")
		assert.Contains(t, res.Reason, `key version "v1"`)
		assert.Contains(t, res.Reason, `replaced with "v2"`)
		assert.Contains(t, res.Reason, "re-export the checkpoint key")
		assert.NotContains(t, res.Reason, "was tampered with")
		assert.False(t, res.Checkpoint.Authenticated)
		assert.Contains(t, strings.Join(res.NotProven, "\n"), "was superseded")
	})

	t.Run("right key after rotate-kek is VALID", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		res := r.verify(ktKey2)
		assert.Equal(t, auditverify.VerdictValid, res.Verdict, res.Reason)
		assert.Empty(t, res.ReasonCode)
	})

	t.Run("modified high-water mark under the right key is BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		r.editHighWater(1, "1")
		res := r.verify(ktKey2)
		assertBrokenNotSuperseded(t, res)
		assert.Contains(t, res.Reason, "high-water mark fails its signature")
	})

	t.Run("modified high-water mark without any rotation is BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.editHighWater(1, "1")
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
	})

	t.Run("stale key, mark claiming a version the records do not name, is BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		r.editHighWater(4, "v9")
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
	})

	t.Run("stale key, transition record's old-key MAC forged, is BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		parts := strings.Split(r.metadata("audit_key_transitions"), "\x1f")
		require.Len(t, parts, 4)
		parts[2] = strings.Repeat("0", len(parts[2]))
		r.setMetadata("audit_key_transitions", strings.Join(parts, "\x1f"))
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
	})

	t.Run("pending transition, mark forged to claim the new version under the current key, is BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		require.NoError(t, r.core.PrepareAuditKeyTransition(r.ctx, ktKey2, "v2"))
		r.editHighWater(4, "v2")
		res := r.verify(fixedCheckpointKey)
		assertBrokenNotSuperseded(t, res)
		assert.Contains(t, res.Reason, "high-water mark fails its signature")
	})

	// REVIEW-4979 F1: the supplied key is the current one; a pending record
	// it signed plus one broken checkpoint signature must not turn tamper
	// evidence into "superseded".
	t.Run("pending transition, mark forged, recorded checkpoint's signature zeroed, is BROKEN under the current key", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		require.NoError(t, r.core.PrepareAuditKeyTransition(r.ctx, ktKey2, "v2"))
		r.editHighWater(1, "1")
		r.editHighWater(4, "v2")
		r.zeroLatestCheckpointSig()
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
		// A junk row after it, so the "a later checkpoint exists" condition
		// holds: the recorded checkpoint's digest still catches it.
		r.appendJunkCheckpoint("v2")
		res := r.verify(fixedCheckpointKey)
		assertBrokenNotSuperseded(t, res)
		assert.Contains(t, res.Reason, "differs from the one key transition #1 recorded")
	})

	t.Run("pending transition, tail truncated, recorded checkpoint's signature zeroed, is BROKEN under the current key", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		require.NoError(t, r.core.PrepareAuditKeyTransition(r.ctx, ktKey2, "v2"))
		r.truncateTail()
		r.editHighWater(4, "v2")
		r.zeroLatestCheckpointSig()
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
		r.appendJunkCheckpoint("v2")
		res := r.verify(fixedCheckpointKey)
		assertBrokenNotSuperseded(t, res)
		assert.Contains(t, res.Reason, "truncated below what key transition #1 certified")
	})

	t.Run("pending transition, tail truncated, junk checkpoint appended, is BROKEN under the current key", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		require.NoError(t, r.core.PrepareAuditKeyTransition(r.ctx, ktKey2, "v2"))
		r.truncateTail()
		r.editHighWater(4, "v2")
		r.appendJunkCheckpoint("v2")
		res := r.verify(fixedCheckpointKey)
		assertBrokenNotSuperseded(t, res)
		assert.Contains(t, res.Reason, "truncated below")
	})

	t.Run("pending transition, junk checkpoint appended after a later one the key signed, is BROKEN under the current key", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		require.NoError(t, r.core.PrepareAuditKeyTransition(r.ctx, ktKey2, "v2"))
		r.logEvents(2, 0)
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		r.editHighWater(4, "v2")
		r.appendJunkCheckpoint("v2")
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
	})

	t.Run("stale key after rotate-kek, later checkpoints under the new key, is INDETERMINATE", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		r.logEvents(2, 0)
		res := r.verify(fixedCheckpointKey)
		assert.Equal(t, auditverify.VerdictIndeterminate, res.Verdict, res.Reason)
		assert.Equal(t, auditverify.ReasonCodeCheckpointKeySuperseded, res.ReasonCode)
		assert.Contains(t, res.Reason, "through event #")
	})

	// A purge the stale key cannot authenticate (its anchor is signed under the
	// new key) must not read as truncation below what the record certified,
	// including when it removed the record's head.
	t.Run("stale key, retention purge before rotate-kek, is not BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.logEvents(4, 30*24*time.Hour)
		r.certify()
		_, err := r.core.PurgeAuditLogs(r.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
		require.NoError(t, err)
		_, _, err = r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		r.rotate(ktKey2, "v2")
		require.Equal(t, auditverify.VerdictValid, r.verify(ktKey2).Verdict, "control: the current key reads VALID")
		res := r.verify(fixedCheckpointKey)
		assert.Equal(t, auditverify.VerdictIndeterminate, res.Verdict, res.Reason)
		assert.True(t, res.RetentionGap.Present && !res.RetentionGap.Authenticated, "fixture: the stale key cannot authenticate the purge")
	})

	t.Run("stale key, retention purge after rotate-kek removed the record's head, is not BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.logEvents(6, 30*24*time.Hour)
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		recHead := r.lastEventID()
		r.rotate(ktKey2, "v2")
		_, err = r.core.PurgeAuditLogs(r.ctx, core.AuditLogRetentionConfig{RetentionDays: 7})
		require.NoError(t, err)
		_, _, err = r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		var n int64
		require.NoError(t, r.db.Model(&models.AuditEvent{}).Where("id = ?", recHead).Count(&n).Error)
		require.Zero(t, n, "fixture: the purge removed the head the transition certified")
		require.Equal(t, auditverify.VerdictValid, r.verify(ktKey2).Verdict, "control: the current key reads VALID")
		res := r.verify(fixedCheckpointKey)
		assert.Equal(t, auditverify.VerdictIndeterminate, res.Verdict, res.Reason)
		assert.True(t, res.RetentionGap.Present && !res.RetentionGap.Authenticated, "fixture: the stale key cannot authenticate the purge")
	})

	// REVIEW-4979 L1: the record the old key signed says the chain was already
	// broken when the key changed; that key must not read "no tamper found".
	t.Run("stale key, chain broken before rotate-kek, is BROKEN with the recorded reason", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.truncateTail()
		require.Equal(t, auditverify.VerdictBroken, r.verify(fixedCheckpointKey).Verdict, "control: truncation reads BROKEN before the rotation")
		r.rotate(ktKey2, "v2")
		r.logEvents(3, 0)
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		res := r.verify(fixedCheckpointKey)
		assertBrokenNotSuperseded(t, res)
		assert.Contains(t, res.Reason, "chain was not valid when key transition #1")
	})

	// The documented residual (INV-AUDITVERIFY-superseded-key-never-tamper-never-valid):
	// a rotate-back whose later record and every checkpoint the key signed
	// since are gone, with nothing touched up to the record's head, reads
	// INDETERMINATE, never VALID. Pinned so a change to it is deliberate.
	t.Run("rotated back, later record dropped, key's later checkpoint broken, is INDETERMINATE (residual)", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		r.rotate(fixedCheckpointKey, "v1")
		r.setMetadata("audit_key_transitions", strings.SplitN(r.metadata("audit_key_transitions"), "\n", 2)[0])
		r.editHighWater(1, "1")
		r.editHighWater(4, "v2")
		r.zeroLatestCheckpointSig()
		res := r.verify(fixedCheckpointKey)
		assert.Equal(t, auditverify.VerdictIndeterminate, res.Verdict, res.Reason)
		assert.Equal(t, auditverify.ReasonCodeCheckpointKeySuperseded, res.ReasonCode)
		assert.Equal(t, 2, res.ExitCode())
	})

	t.Run("pending transition, events after its head deleted, junk checkpoint appended, is INDETERMINATE (residual)", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		require.NoError(t, r.core.PrepareAuditKeyTransition(r.ctx, ktKey2, "v2"))
		r.logEvents(2, 0)
		require.NoError(t, r.db.Exec(`DELETE FROM audit_events WHERE id > (SELECT MAX(id) - 2 FROM audit_events)`).Error)
		r.editHighWater(4, "v2")
		r.appendJunkCheckpoint("v2")
		res := r.verify(fixedCheckpointKey)
		assert.Equal(t, auditverify.VerdictIndeterminate, res.Verdict, res.Reason)
		assert.Equal(t, auditverify.ReasonCodeCheckpointKeySuperseded, res.ReasonCode)
		assert.Equal(t, 2, res.ExitCode())
	})

	t.Run("rotated back to the first key, modified mark under it is BROKEN", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		r.rotate(fixedCheckpointKey, "v1")
		require.Equal(t, auditverify.VerdictValid, r.verify(fixedCheckpointKey).Verdict, "control: v1 is current again")
		r.editHighWater(1, "1")
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
	})

	t.Run("rotated back, forged record appended and claimed by the mark, is BROKEN under the current key", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.certify()
		r.rotate(ktKey2, "v2")
		_, _, err := r.core.WriteAuditCheckpoint(r.ctx)
		require.NoError(t, err)
		r.rotate(fixedCheckpointKey, "v1")
		val := r.metadata("audit_key_transitions")
		recs, err := auditverify.ParseKeyTransitions(val)
		require.NoError(t, err)
		require.Len(t, recs, 2)
		// Links up (seq, prev, old = previous new) but carries no valid MAC: a
		// DB-only actor can write it, not sign it.
		payload := `{"v":1,"seq":3,"old_kid":"v1","new_kid":"v9","prev":"` + recs[1].Digest() + `"}`
		forged := "akt-v1\x1f" + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "\x1f" + strings.Repeat("0", 64) + "\x1f" + strings.Repeat("0", 64)
		r.setMetadata("audit_key_transitions", val+"\n"+forged)
		_, err = auditverify.ParseKeyTransitions(val + "\n" + forged)
		require.NoError(t, err, "fixture: the forged record must parse, or the case tests the parser")
		r.editHighWater(4, "v9")
		assertBrokenNotSuperseded(t, r.verify(fixedCheckpointKey))
	})
}

func TestStaleCheckpointKey_SQLite(t *testing.T) {
	t.Parallel()
	runStaleKeyCases(t, sqliteStaleKeyRig)
}

func TestStaleCheckpointKey_Postgres(t *testing.T) {
	requirePGDSN(t)
	t.Parallel()
	runStaleKeyCases(t, pgStaleKeyRig)
}
