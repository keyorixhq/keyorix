package auditverify_test

// The in-chain marker (#5291) against unbound (v1) artifacts, built only
// with APIs that predate the binding, so these also run against a verifier
// that does not know it: there each case reads VALID.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// markedTrail logs events around a marker with desc, stores the id row when
// row is set, and signs an unbound (v1) checkpoint and high-water mark.
func markedTrail(t *testing.T, desc, row string) *auditverify.Result {
	t.Helper()
	f := newDiffFixture(t)
	ctx := context.Background()
	tr := true
	for _, typ := range []string{"secret.read", "secret.read", "system.audit_deployment_bound", "secret.read"} {
		d := "event"
		if typ == "system.audit_deployment_bound" {
			d = desc
		}
		require.NoError(t, f.local.LogAuditEvent(ctx, &models.AuditEvent{EventType: typ, Description: d, Success: &tr,
			EventTime: time.Now().UTC().Truncate(time.Second), ActorType: "user"}))
	}
	if row != "" {
		require.NoError(t, f.db.Save(&models.SystemMetadata{Key: "audit_deployment_id", Value: row}).Error)
	}
	db := f.openIndependent()
	_, head, _, _, _, err := db.EventRange(ctx)
	require.NoError(t, err)
	hash, _, err := db.AuditEntryHashByID(ctx, head)
	require.NoError(t, err)
	cp := &auditverify.Checkpoint{ChainedEvents: int64(head), HeadID: head, HeadHash: hash, KeyVersion: "v1"} //nolint:gosec // small test id
	cp.Signature = auditverify.SignCheckpoint(cp, fixedCheckpointKey)
	require.NoError(t, f.db.Create(&models.AuditCheckpoint{ChainedEvents: cp.ChainedEvents, HeadID: uint(head), HeadHash: hash,
		KeyVersion: "v1", Signature: cp.Signature}).Error)
	require.NoError(t, f.db.Save(&models.SystemMetadata{Key: "audit_checkpoint_highwater", Value: auditverify.EncodeHighWater(cp, cp.Signature)}).Error)
	r, err := auditverify.Verify(ctx, f.openIndependent(), auditverify.Options{CheckpointKey: fixedCheckpointKey})
	require.NoError(t, err)
	return r
}

const markerDesc = "audit trail bound to this deployment (deployment dep-A)"

func requireMarkerBroken(t *testing.T, r *auditverify.Result, want string) {
	t.Helper()
	require.Equal(t, auditverify.VerdictBroken, r.Verdict, r.Reason)
	assert.Contains(t, r.Reason, want)
	assert.NotContains(t, r.Reason, "dep-A")
}

// An unbound checkpoint and high-water mark after the marker: put back from
// before the binding, or another deployment's.
func TestDeploymentMarker_UnboundCheckpointAfterMarkerBroken(t *testing.T) {
	requireMarkerBroken(t, markedTrail(t, markerDesc, "dep-A"), "downgrade")
}

func TestDeploymentMarker_UnreadableMarkerBroken(t *testing.T) {
	requireMarkerBroken(t, markedTrail(t, "audit trail bound to this deployment", "dep-A"), "names no readable deployment id")
}

func TestDeploymentMarker_MissingRowBroken(t *testing.T) {
	requireMarkerBroken(t, markedTrail(t, markerDesc, ""), "audit_deployment_id row is missing")
}

func TestDeploymentMarker_ForeignRowBroken(t *testing.T) {
	r := markedTrail(t, markerDesc, "dep-B")
	requireMarkerBroken(t, r, "the audit_deployment_id row names deployment")
	assert.NotContains(t, r.Reason, "dep-B")
}
