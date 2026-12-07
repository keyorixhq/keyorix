// audit_stored_kid_not_quoted_test.go — a key version read back from a STORED record (a seal,
// a key transition, a checkpoint row, the verification state row) is not quoted in the reason
// text the verifier reports: that text becomes an audit-event description
// (system.audit_verification_state_discontinuity, audit_chain_verification_failed) and the API
// reason. The record is parsed before any MAC check and is writable by whoever can write the
// row, so its key version is attacker-controlled bytes in exactly the tamper case
// (INV-CORE-audit-description-no-external-error-text, KFZ-2026-206 class).
//
// The CURRENT key version comes from the operator's key files and stays quoted with %q: the
// tests assert that too, so the redaction cannot silently drop the part that is safe. The
// damage text of a malformed transition record list (Reset) is core's own constant plus a
// record number, never a stored value: asserted here as the keep decision for that site.
package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// storedKIDCanary stands for attacker-chosen bytes in a stored key version.
const storedKIDCanary = "CANARYKID-9c1f-s3cr3t"

// assertNoCanaryInVerifierRows fails when a row the verifier wrote from a stored record
// carries the canary. The honest system.audit_key_transition row is out of scope: it names
// the version the operator passed to the rotation command.
func assertNoCanaryInVerifierRows(t *testing.T, e *fcEnv) {
	t.Helper()
	var rows []models.AuditEvent
	require.NoError(t, e.db.Where("description LIKE ? AND event_type IN ?", "%"+storedKIDCanary+"%",
		[]string{auditVerifyStateDiscontinuityEvent, auditChainVerificationFailedEvent, "system.audit_verification_state_rejected"}).Find(&rows).Error)
	assert.Empty(t, rows, "no verifier row may quote a stored key version")
}

// forgeStateRowKID rewrites the kid claimed inside the stored verification state row and
// leaves its signature as it was: a DB-write actor's relabel, which fails the MAC.
func forgeStateRowKID(t *testing.T, e *fcEnv, kid string) {
	t.Helper()
	parts := strings.Split(fcStateValue(t, e.db), auditVerifyStateSep)
	require.Len(t, parts, 3, "precondition: a stored avs-v1 row")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	m["kid"] = kid
	raw, err = json.Marshal(m)
	require.NoError(t, err)
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	fcSetStateValue(t, e.db, strings.Join(parts, auditVerifyStateSep))
}

// (1) seal.go: a seal record whose stored kid differs from the current key version.
func TestAuditStoredKID_SealRecordNotQuoted(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		rec := &auditSeal{V: 1, Seq: 1, Gaps: []AuditSealGap{{LastGoodID: 1, LastGoodHash: "a", ResumeID: 3, ResumeHash: "b"}}}
		payload, err := json.Marshal(rec)
		require.NoError(t, err)
		rec.payload, rec.kid, rec.mac = payload, storedKIDCanary, strings.Repeat("0", 64)
		require.NoError(t, e.c.storage.SetSystemMetadata(ctx, auditSealsKey, encodeAuditSeals([]*auditSeal{rec})))

		set, err := e.c.readAuditSeals(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, set.problem, "precondition: a seal under another key version does not authenticate")
		assert.Contains(t, set.problem, "claims a key version other than the current key version "+`"v1"`, "the current key version stays quoted")
		assert.NotContains(t, set.problem, storedKIDCanary)
	})
}

// (2) key_transition.go: the latest record names another epoch than the current key.
func TestAuditStoredKID_TransitionRecordNotQuoted(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		// An honest v1 -> canary change is recorded; the key then changes again to v3 without
		// a record, so the stored record names neither v3 as new nor as old. The reason is
		// asked of the function directly: through a tick the state row's own epoch check
		// reports first (case 3).
		require.NoError(t, e.c.PrepareAuditKeyTransition(ctx, aktNewKey, storedKIDCanary))
		aktOnKey(t, e, aktNewKey, storedKIDCanary, true)
		c3 := aktOnKey(t, e, aktKey3, "v3", true)

		why, err := c3.auditKeyTransitionProblem(ctx, nil, auditVerifyEvidence{})
		require.NoError(t, err)
		assert.Contains(t, why, "is for another key epoch than the current key version "+`"v3"`, "the current key version stays quoted")
		assert.NotContains(t, why, storedKIDCanary)

		fcTick(t, e, c3)
		r := incrVerify(t, c3)
		assert.Equal(t, AuditVerifyStatusBroken, r.Status)
		assert.NotContains(t, r.Reason, storedKIDCanary)
		assertNoCanaryInVerifierRows(t, e)
	})
}

// (3) audit_verify_state.go: a stored state row whose claimed kid was rewritten (its MAC fails).
func TestAuditStoredKID_StateRowNotQuoted(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		fcCertify(t, e)
		forgeStateRowKID(t, e, storedKIDCanary)
		c := e.restart()
		fcTick(t, e, c)

		assertDiscontinuity(t, e, c, "key epoch")
		r := incrVerify(t, c)
		assert.Contains(t, r.Reason, "under the current key version "+`"v1"`+" and claims another key version", "the current key version stays quoted")
		assert.NotContains(t, r.Reason, storedKIDCanary)
		assertNoCanaryInVerifierRows(t, e)
	})
}

// (4) audit_verify_state.go: the latest checkpoint row fails its signature and claims a key version.
func TestAuditStoredKID_CheckpointRowNotQuoted(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		cp, err := e.restart().storage.LatestAuditCheckpoint(ctx)
		require.NoError(t, err)
		require.NoError(t, e.db.Model(&models.AuditCheckpoint{}).Where("id = ?", cp.ID).
			Updates(map[string]any{"signature": strings.Repeat("0", 64), "key_version": storedKIDCanary}).Error)

		why, err := e.restart().auditCheckpointTrailUnauthenticated(ctx)
		require.NoError(t, err)
		assert.Contains(t, why, "fails its signature under the current key")
		assert.NotContains(t, why, storedKIDCanary)
	})
}

// (5) key_transition.go Reset: kept (the keep decision). A record list that does not link up,
// with attacker-chosen key versions inside it, is described by core's constant and a record
// number only, so the Reset stored in the replacement record never carries them.
func TestAuditStoredKID_TransitionResetCarriesOnlyConstantAndRecordNumber(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		r1 := &auditKeyTransition{V: 1, Seq: 1, OldKID: "v0", NewKID: storedKIDCanary}
		p1, err := json.Marshal(r1)
		require.NoError(t, err)
		r1.payload, r1.macOld, r1.macNew = p1, "00", "00"
		r2 := &auditKeyTransition{V: 1, Seq: 2, OldKID: storedKIDCanary + "-unlinked", NewKID: storedKIDCanary + "-next", Prev: "not-the-digest"}
		p2, err := json.Marshal(r2)
		require.NoError(t, err)
		r2.payload, r2.macOld, r2.macNew = p2, "00", "00"
		require.NoError(t, e.c.storage.SetSystemMetadata(ctx, auditKeyTransitionsKey, encodeAuditKeyTransitions([]*auditKeyTransition{r1, r2})))
		_, perr := parseAuditKeyTransitions(aktTransitionsValue(t, e.db))
		require.Error(t, perr, "precondition: the stored list does not link up")

		require.NoError(t, e.c.PrepareAuditKeyTransition(ctx, aktNewKey, "v2"))
		recs, err := parseAuditKeyTransitions(aktTransitionsValue(t, e.db))
		require.NoError(t, err)
		require.Len(t, recs, 1)
		assert.Contains(t, recs[0].Reset, errAuditKeyTransitionMalformed.Error())
		assert.Contains(t, recs[0].Reset, "record #2 does not follow the record before it")
		assert.NotContains(t, recs[0].Reset, storedKIDCanary)
	})
}
