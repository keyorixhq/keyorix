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
	res, err := auditverify.Verify(r.ctx, r.open(), auditverify.Options{CheckpointKey: key})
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
