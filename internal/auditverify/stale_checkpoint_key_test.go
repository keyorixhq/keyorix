package auditverify_test

// #4922: a checkpoint key exported before rotate-kek makes the high-water mark
// fail its signature. The verdict stays BROKEN (exit 1); the reason names the
// two key versions instead of suggesting tampering, but only when a key
// transition record's old-key MAC proves the supplied key was replaced. Every
// other signature failure keeps the tamper wording.

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	staleKeyHint = "re-export the key after every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file"
	tamperWords  = "the high-water row was tampered with, or the wrong key was supplied"
)

func assertBroken(t *testing.T, r *auditverify.Result) {
	t.Helper()
	require.Equal(t, auditverify.VerdictBroken, r.Verdict, r.Reason)
	require.Equal(t, 1, r.ExitCode(), "the exit code stays 1 (BROKEN)")
}

// rewriteHighWater replaces the stored high-water mark with edit applied to it,
// keeping the original signature (a raw-SQL tamper).
func (f *diffFixture) rewriteHighWater(edit func(cp *auditverify.Checkpoint)) {
	f.t.Helper()
	var row models.SystemMetadata
	require.NoError(f.t, f.db.Where(&models.SystemMetadata{Key: "audit_checkpoint_highwater"}).First(&row).Error)
	cp, sig, ok := auditverify.ParseHighWater(row.Value)
	require.True(f.t, ok, "fixture: high-water mark must parse")
	edit(cp)
	f.exec(`UPDATE system_metadata SET value = ? WHERE key = ?`, auditverify.EncodeHighWater(cp, sig), "audit_checkpoint_highwater")
}

func TestStaleCheckpointKey_ReasonNamesKeyVersions(t *testing.T) {
	t.Parallel()
	f := rotated(t)
	_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)

	r := f.verifyWith(fixedCheckpointKey)
	assertBroken(t, r)
	assert.Contains(t, r.Reason, `supplied checkpoint key is version "v1", the instance signed with "v2"`)
	assert.Contains(t, r.Reason, staleKeyHint)
	assert.NotContains(t, r.Reason, "tampered")

	// Control: the current key and the current key plus the old one stay VALID.
	assert.Equal(t, auditverify.VerdictValid, f.verifyWith(ktKey2).Verdict)
	assert.Equal(t, auditverify.VerdictValid, f.verifyWith(ktKey2, fixedCheckpointKey).Verdict)
}

// Two rotations: each superseded key is named by its own version.
func TestStaleCheckpointKey_TwoRotations(t *testing.T) {
	t.Parallel()
	f := rotated(t)
	_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	require.NoError(t, f.core.PrepareAuditKeyTransition(f.ctx, ktKey3, "v3"))
	c3 := core.NewKeyorixCore(f.local)
	c3.SetAuditCheckpointKey(ktKey3, "v3")
	done, err := c3.CompleteAuditKeyTransition(f.ctx)
	require.NoError(t, err)
	require.True(t, done)
	f.core = c3
	f.logEvents(2, 0)
	_, _, err = f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)

	for version, key := range map[string][]byte{"v1": fixedCheckpointKey, "v2": ktKey2} {
		r := f.verifyWith(key)
		assertBroken(t, r)
		assert.Contains(t, r.Reason, `supplied checkpoint key is version "`+version+`", the instance signed with "v3"`)
		assert.Contains(t, r.Reason, staleKeyHint)
	}
	assert.Equal(t, auditverify.VerdictValid, f.verifyWith(ktKey3).Verdict)
}

// A tampered high-water row under the right (current) key keeps the tamper
// wording, also when the tamper makes the row claim a superseded key version.
func TestStaleCheckpointKey_SameVersionTamperKeepsTamperWording(t *testing.T) {
	t.Parallel()
	cases := map[string]func(cp *auditverify.Checkpoint){
		"chained count raised":          func(cp *auditverify.Checkpoint) { cp.ChainedEvents++ },
		"claims the old key version":    func(cp *auditverify.Checkpoint) { cp.KeyVersion = "v1" },
		"claims an unknown key version": func(cp *auditverify.Checkpoint) { cp.KeyVersion = "v9" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := rotated(t)
			_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
			require.NoError(t, err)
			f.rewriteHighWater(edit)

			r := f.verifyWith(ktKey2)
			assertBroken(t, r)
			assert.Contains(t, r.Reason, tamperWords)
			assert.NotContains(t, r.Reason, staleKeyHint)
		})
	}
}

// The superseded key is named only when the row claims another version: a row
// tampered to claim the supplied (old) key's own version is a tamper.
func TestStaleCheckpointKey_RowClaimingTheSuppliedVersionIsTamper(t *testing.T) {
	t.Parallel()
	f := rotated(t)
	_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	f.rewriteHighWater(func(cp *auditverify.Checkpoint) { cp.KeyVersion = "v1" })

	r := f.verifyWith(fixedCheckpointKey)
	assertBroken(t, r)
	assert.Contains(t, r.Reason, tamperWords)
	assert.NotContains(t, r.Reason, staleKeyHint)
}

// No key transition record names the key (never rotated, or a foreign key): the
// tamper wording stays.
func TestStaleCheckpointKey_UnprovenKeyKeepsTamperWording(t *testing.T) {
	t.Parallel()
	t.Run("no rotation", func(t *testing.T) {
		f := newDiffFixture(t)
		f.logEvents(4, 0)
		_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
		require.NoError(t, err)
		r := f.verifyWith(ktKey2)
		assertBroken(t, r)
		assert.Contains(t, r.Reason, tamperWords)
	})
	t.Run("foreign key after a rotation", func(t *testing.T) {
		f := rotated(t)
		_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
		require.NoError(t, err)
		r := f.verifyWith(bytes.Repeat([]byte{0x5}, 32))
		assertBroken(t, r)
		assert.Contains(t, r.Reason, tamperWords)
		assert.NotContains(t, r.Reason, staleKeyHint)
	})
}
