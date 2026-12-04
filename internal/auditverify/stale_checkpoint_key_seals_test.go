package auditverify_test

// #4922 on an instance with accepted-loss seals: rotate-kek re-signs the seal
// row under the new key, so a checkpoint key exported before the rotation
// fails the seal check before the high-water mark is ever looked at. The
// verdict stays BROKEN (exit 1); the reason names the two key versions instead
// of "forged or altered", but only when a key transition record's old-key MAC
// proves the supplied key was replaced and the seal claims a version a later
// transition introduced. Every other seal signature failure keeps the tamper
// wording.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
)

const (
	staleSealReason = `seal #1 fails its signature under the supplied checkpoint key: supplied checkpoint key is version "v1", ` +
		`the instance signed with "v2"`
	sealTamperWords = "(forged or altered, or the wrong key)"
)

// sealedRotated seals a gap on a v1 chain, then rotates to v2 the way the
// commands do (prepare on the v1 process, complete on a v2 process).
func sealedRotated(t *testing.T) *diffFixture {
	t.Helper()
	f := sealed(t, "id = 4")
	require.NoError(t, f.core.PrepareAuditKeyTransition(f.ctx, ktKey2, "v2"))
	c2 := core.NewKeyorixCore(f.local)
	c2.SetAuditCheckpointKey(ktKey2, "v2")
	done, err := c2.CompleteAuditKeyTransition(f.ctx)
	require.NoError(t, err)
	require.True(t, done)
	f.core = c2
	f.logEvents(2, 0)
	_, _, err = f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	return f
}

// setSealKeyVersion rewrites the key version the first seal record claims,
// keeping its MAC (a raw-SQL tamper).
func (f *diffFixture) setSealKeyVersion(kid string) {
	f.t.Helper()
	parts := strings.Split(f.sealsValue(), "\x1f")
	parts[2] = kid
	f.exec(`UPDATE system_metadata SET value = ? WHERE key = ?`, strings.Join(parts, "\x1f"), "audit_seals")
}

func assertStaleSealReason(t *testing.T, r *auditverify.Result) {
	t.Helper()
	assertBroken(t, r)
	assert.True(t, strings.HasPrefix(r.Reason, "the audit seal record cannot be trusted: "+staleSealReason),
		"the stale key leads the reason: %s", r.Reason)
	assert.Contains(t, r.Reason, staleKeyHint)
	assert.NotContains(t, r.Reason, sealTamperWords)
	assert.False(t, r.Seal.Authenticated, "a seal that fails its signature is never trusted")
}

func assertSealTamperReason(t *testing.T, r *auditverify.Result) {
	t.Helper()
	assertBroken(t, r)
	assert.Contains(t, r.Reason, sealTamperWords)
	assert.NotContains(t, r.Reason, staleKeyHint)
}

func TestStaleCheckpointKey_Seals_ReasonNamesKeyVersions(t *testing.T) {
	t.Parallel()
	f := sealedRotated(t)
	assertStaleSealReason(t, f.verifyWith(fixedCheckpointKey))

	// Control: the current key, alone or with the old one, still reads SEALED.
	for _, r := range []*auditverify.Result{f.verifyWith(ktKey2), f.verifyWith(ktKey2, fixedCheckpointKey)} {
		assert.Equal(t, auditverify.VerdictSealed, r.Verdict, r.Reason)
		assert.Equal(t, 4, r.ExitCode())
	}
}

// A seal accepted after the rotation, under the current key, is named the same
// way: the stale key is older than the version every seal is signed with.
func TestStaleCheckpointKey_Seals_AcceptedAfterRotation(t *testing.T) {
	t.Parallel()
	f := rotated(t)
	f.exec("DELETE FROM audit_events WHERE id = 3")
	v := f.oracle()
	require.False(t, v.Valid)
	plan, err := f.core.PlanAuditLossAcceptance(f.ctx, core.AuditLossRequest{BrokenIDs: []uint{*v.FirstBrokenID}, Operator: "ops",
		OSUser: "keyorix", Reason: "INC-9", Evidence: sealDiffEvidence})
	require.NoError(t, err)
	_, err = f.core.AcceptAuditLoss(f.ctx, plan)
	require.NoError(t, err)

	assertStaleSealReason(t, f.verifyWith(fixedCheckpointKey))
	assert.Equal(t, auditverify.VerdictSealed, f.verifyWith(ktKey2).Verdict)
}

// A seal row modified after the rotation stays BROKEN under every key: under
// the current key the reason is the tamper wording; under the stale key it is
// the stale-key reason (re-exporting the key then shows the tamper).
func TestStaleCheckpointKey_Seals_ModifiedRowStaysBroken(t *testing.T) {
	t.Parallel()
	f := sealedRotated(t)
	f.rewriteSealPayload(`"operator":"ops"`, `"operator":"mallory"`)

	assertSealTamperReason(t, f.verifyWith(ktKey2))
	assertSealTamperReason(t, f.verifyWith(ktKey2, fixedCheckpointKey))
	assertStaleSealReason(t, f.verifyWith(fixedCheckpointKey))
}

// The superseded key is named only when the seal claims a version a later key
// transition introduced. A seal claiming the supplied key's own version, or a
// version no record names, is a tamper.
func TestStaleCheckpointKey_Seals_ClaimedVersionNotLaterKeepsTamperWording(t *testing.T) {
	t.Parallel()
	for _, kid := range []string{"v1", "v9"} {
		t.Run(kid, func(t *testing.T) {
			t.Parallel()
			f := sealedRotated(t)
			f.setSealKeyVersion(kid)
			assertSealTamperReason(t, f.verifyWith(fixedCheckpointKey))
			assertSealTamperReason(t, f.verifyWith(ktKey2))
		})
	}
}

// Same-version failure: the current key against a seal forged under another
// key keeps the tamper wording.
func TestStaleCheckpointKey_Seals_SameVersionForgedKeepsTamperWording(t *testing.T) {
	t.Parallel()
	f := sealedRotated(t)
	// The seal keeps claiming v2, MACed under a key that is not v2's.
	parts := strings.Split(f.sealsValue(), "\x1f")
	require.Len(t, parts, 4)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	mac := hmac.New(sha256.New, ktKey3)
	mac.Write([]byte("auditseal-v1\x00" + parts[2] + "\x00"))
	mac.Write(payload)
	parts[3] = hex.EncodeToString(mac.Sum(nil))
	f.exec(`UPDATE system_metadata SET value = ? WHERE key = ?`, strings.Join(parts, "\x1f"), "audit_seals")

	assertSealTamperReason(t, f.verifyWith(ktKey2))
	assertSealTamperReason(t, f.verifyWith(ktKey2, fixedCheckpointKey))
}

// The key version cannot be proven: no rotation happened, a foreign key, or
// the key transition row is unreadable. The tamper wording stays.
func TestStaleCheckpointKey_Seals_UnprovenKeyKeepsTamperWording(t *testing.T) {
	t.Parallel()
	t.Run("no rotation", func(t *testing.T) {
		t.Parallel()
		f := sealed(t, "id = 4")
		assertSealTamperReason(t, f.verifyWith(ktKey2))
	})
	t.Run("foreign key after a rotation", func(t *testing.T) {
		t.Parallel()
		f := sealedRotated(t)
		assertSealTamperReason(t, f.verifyWith(ktKey3))
	})
	t.Run("key transition row unreadable", func(t *testing.T) {
		t.Parallel()
		f := sealedRotated(t)
		f.setTransitionsValue("not a key transition record")
		assertSealTamperReason(t, f.verifyWith(fixedCheckpointKey))
	})
	t.Run("key transition old-key MAC altered", func(t *testing.T) {
		t.Parallel()
		f := sealedRotated(t)
		parts := strings.Split(f.transitionsValue(), "\x1f")
		require.Len(t, parts, 4)
		parts[2] = strings.Repeat("0", len(parts[2]))
		f.setTransitionsValue(strings.Join(parts, "\x1f"))
		assertSealTamperReason(t, f.verifyWith(fixedCheckpointKey))
	})
}

// PostgreSQL: the same rotation over a sealed chain gives the same reason.
func TestStaleCheckpointKey_Seals_Postgres(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	f.logEvents(12, time.Hour)
	_, _, err := f.core.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	require.NoError(t, f.db.Exec("DELETE FROM audit_events WHERE id = 4").Error)
	v, err := f.core.VerifyAuditChain(f.ctx)
	require.NoError(t, err)
	require.False(t, v.Valid)
	plan, err := f.core.PlanAuditLossAcceptance(f.ctx, core.AuditLossRequest{BrokenIDs: []uint{*v.FirstBrokenID}, Operator: "ops",
		OSUser: "keyorix", Reason: "INC-7", Evidence: sealDiffEvidence})
	require.NoError(t, err)
	_, err = f.core.AcceptAuditLoss(f.ctx, plan)
	require.NoError(t, err)
	require.NoError(t, f.core.PrepareAuditKeyTransition(f.ctx, ktKey2, "v2"))
	c2 := core.NewKeyorixCore(f.local)
	c2.SetAuditCheckpointKey(ktKey2, "v2")
	done, err := c2.CompleteAuditKeyTransition(f.ctx)
	require.NoError(t, err)
	require.True(t, done)

	verify := func(key []byte) *auditverify.Result {
		r, err := auditverify.Verify(f.ctx, f.openIndependent(), auditverify.Options{CheckpointKey: key})
		require.NoError(t, err)
		return r
	}
	assertStaleSealReason(t, verify(fixedCheckpointKey))
	assert.Equal(t, auditverify.VerdictSealed, verify(ktKey2).Verdict)
	assertSealTamperReason(t, verify(ktKey3))
}
