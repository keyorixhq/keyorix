// audit_seal_repair_test.go — a repaired audit row (audit_seal_repair.go; ADR
// draft docs/adr-draft-audit-modified-row-repair.md, option B, #4824). The
// fixtures modify a row with a plain UPDATE, then repair it through
// ApplyAuditRowRepair, the write sequence `admin audit repair-row` will call.
// The differential and tamper cases against the independent verifier are in
// internal/auditverify/repair_differential_test.go.
//
// Every case runs on SQLite and, with KEYORIX_TEST_PG_DSN, on PostgreSQL.
package core

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const repairSourceDigest = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func repairRowOf(t *testing.T, db *gorm.DB, id uint) *models.AuditEvent {
	t.Helper()
	var r models.AuditEvent
	require.NoError(t, db.First(&r, id).Error)
	return &r
}

func repairRestorer(db *gorm.DB) AuditRowRestorer {
	return func(ctx context.Context, o *models.AuditEvent) error { return db.WithContext(ctx).Save(o).Error }
}

// repairModify changes row id after it was written and returns the original
// and the modified row.
func repairModify(t *testing.T, e *fcEnv, id uint) (orig, modified *models.AuditEvent) {
	t.Helper()
	orig = repairRowOf(t, e.db, id)
	require.NoError(t, e.db.Exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged by a database writer", id).Error)
	return orig, repairRowOf(t, e.db, id)
}

func repairReq(orig, modified *models.AuditEvent) *AuditRowRepair {
	return &AuditRowRepair{
		Rows: []AuditRowRepairRow{{CertifiedHash: orig.EntryHash, PinSource: "signed checkpoint", Modified: modified, Original: orig,
			OriginalSourceDigest: repairSourceDigest}},
		Operator: "ops-oncall", Approver: "sec-officer", OSUser: "keyorix", Reason: "INC-77: description rewritten", Evidence: sealEvidence,
	}
}

// TestRepairRow_ProvenOriginal_RepairedNeverValid: after the repair every view
// reads "repaired" (incremental, posture, full walk, full job), never valid,
// on a fresh process too; the walk verifies, the row holds the original,
// there is one in-chain repair event and checkpoints resume.
func TestRepairRow_ProvenOriginal_RepairedNeverValid(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		orig, modified := repairModify(t, e, 4)
		assertBroken(t, e, e.c)

		res, err := e.c.ApplyAuditRowRepair(ctx, repairReq(orig, modified), repairRestorer(e.db))
		require.NoError(t, err)
		assert.Equal(t, 1, res.Seq)
		assert.Len(t, res.Digest, 64)
		assert.Equal(t, orig.Description, repairRowOf(t, e.db, 4).Description)

		c := e.restart()
		r := sealSettle(t, e, c)
		assert.Equal(t, AuditVerifyStatusRepaired, r.Status, "%s %s", r.Reason, r.NotProvenReason)
		assert.False(t, r.Valid)
		assert.Contains(t, r.StateReason, "the audit chain is repaired")
		assert.Contains(t, r.StateReason, "approved by sec-officer")
		p, err := c.AuditVerificationStatus(ctx)
		require.NoError(t, err)
		assert.Equal(t, AuditVerifyStatusRepaired, p.Status, "posture: %s %s", p.Reason, p.NotProvenReason)
		posture := &CompliancePosture{}
		applyAuditIntegrityPosture(posture, &complianceSnapshot{auditChain: p})
		assert.False(t, posture.AuditIntegrity.ChainVerified, "posture chain_verified is false on a repaired chain")
		assert.Equal(t, AuditVerifyStatusRepaired, posture.AuditIntegrity.VerificationStatus)
		assert.Contains(t, posture.AuditIntegrity.Reason, "repaired")

		v, err := c.VerifyAuditChain(ctx)
		require.NoError(t, err)
		assert.True(t, v.Valid, v.Reason)
		assert.Equal(t, 1, v.Seals)
		assert.Equal(t, 1, v.SealRepairs)
		assert.Equal(t, AuditVerifyStatusRepaired, fullAuditVerifyReport(v).Status)
		id := startFullJobWhenFree(t, c)
		j := waitAuditJob(t, c, id)
		require.NotNil(t, j.Result)
		assert.Equal(t, AuditVerifyStatusRepaired, j.Result.Status, "full job: %s", j.Result.Reason)
		assert.False(t, j.Result.Valid)
		assert.Equal(t, AuditVerifyStatusRepaired, incrVerify(t, c).Status, "a full verification does not make it valid")
		assert.Equal(t, int64(1), countEvents(t, e.db, auditRepairEvent))
		assert.Equal(t, int64(0), countEvents(t, e.db, auditSealEvent))

		logIncrEvents(t, c, e.clk, 2)
		_, written, err := c.WriteAuditCheckpoint(ctx)
		require.NoError(t, err)
		assert.True(t, written, "checkpoints resume after the repair")
	})
}

// TestRepairRow_Refused_WritesNothing: ApplyAuditRowRepair refuses, before it
// writes anything, a request a verifier would reject or the ADR excludes: one
// person in both roles, an original that is not the certified one, a control
// event, a row already repaired.
func TestRepairRow_Refused_WritesNothing(t *testing.T) {
	fcRun(t, func(t *testing.T, e *fcEnv) {
		ctx := context.Background()
		fcCertify(t, e)
		orig, modified := repairModify(t, e, 4)
		apply := func(req *AuditRowRepair, want string) {
			t.Helper()
			before := sealWriteState(t, e.c)
			_, err := e.c.ApplyAuditRowRepair(ctx, req, repairRestorer(e.db))
			require.ErrorIs(t, err, ErrAuditRowRepairRefused)
			assert.Contains(t, err.Error(), want)
			assert.Equal(t, before, sealWriteState(t, e.c), "a refused repair wrote something")
		}

		same := repairReq(orig, modified)
		same.Approver = "OPS-ONCALL"
		apply(same, "two different people")

		other := repairReq(orig, modified)
		other.Rows[0].CertifiedHash = modified.PrevHash
		apply(other, "not the certified hash")

		ctl := *orig
		ctl.EventType = auditKeyTransitionEvent
		apply(repairReq(&ctl, modified), "audit control evidence")

		_, err := e.c.ApplyAuditRowRepair(ctx, repairReq(orig, modified), repairRestorer(e.db))
		require.NoError(t, err)
		again, modified2 := repairModify(t, e, 4)
		apply(repairReq(again, modified2), "already repaired")
	})
}

// TestObserveAuditSealRecords_ByKind: the keyorix_audit_verify_seal_records
// gauge counts authenticated records by kind.
func TestObserveAuditSealRecords_ByKind(t *testing.T) {
	observeAuditSealRecords([]*auditSeal{{V: 1}, {V: 2, Kind: auditSealKindRepair}, {V: 2, Kind: auditSealKindRepair}})
	assert.InDelta(t, 1, testutil.ToFloat64(auditVerifySealRecords.WithLabelValues("loss")), 0)
	assert.InDelta(t, 2, testutil.ToFloat64(auditVerifySealRecords.WithLabelValues("repair")), 0)
	observeAuditSealRecords(nil)
	assert.InDelta(t, 0, testutil.ToFloat64(auditVerifySealRecords.WithLabelValues("repair")), 0)
}
