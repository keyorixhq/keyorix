package core

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// The names the minting side (DEPLOYBIND-2) writes are the ones the offline
// verifier reads: the id row, and the marker its deployment_binding tests log.
func TestAuditDeploymentNames_MatchVerifier(t *testing.T) {
	t.Parallel()
	assert.Equal(t, auditverify.DeploymentIDKey, auditDeploymentIDKey)
	assert.Equal(t, "system.audit_deployment_bound", auditDeploymentBoundEvent)
}

// The v3 (deployment-bound) forms, #5291. internal/auditverify's
// TestDeploymentV3_ExactByteFormat pins the same strings on the offline side
// (INV-AUDITVERIFY-03); a change on one side only fails one of the two.

func TestCheckpointCanonicalV3_ExactByteFormat(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "v3\x00dep-A\x000\x00\x0042\x007\x00abc123\x00v1",
		checkpointCanonicalSealed(42, 7, "abc123", "v1", auditSealBinding{DeploymentID: "dep-A"}))
	assert.Equal(t, "v3\x00dep-A\x002\x00d1g\x0042\x007\x00abc123\x00v1",
		checkpointCanonicalSealed(42, 7, "abc123", "v1", auditSealBinding{N: 2, Digest: "d1g", DeploymentID: "dep-A"}))
	// No id: v1/v2 byte-identical to before the binding.
	assert.Equal(t, "v1\x0042\x007\x00abc123\x00v1", checkpointCanonicalSealed(42, 7, "abc123", "v1", auditSealBinding{}))
	assert.Equal(t, "v2\x002\x00d1g\x0042\x007\x00abc123\x00v1",
		checkpointCanonicalSealed(42, 7, "abc123", "v1", auditSealBinding{N: 2, Digest: "d1g"}))
}

func TestAuditRetentionAnchorCanonicalV3_ExactByteFormat(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "retanchor-v3\x00dep-A\x009\x00prevhash\x00entryhash\x001234\x00v1",
		auditRetentionAnchorCanonicalV3("dep-A", 9, "prevhash", "entryhash", 1234, "v1"))
	assert.Equal(t, "v3\x1fdep-A\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1fv1\x1fsig",
		auditRetentionAnchorValueV3("dep-A", 9, "prevhash", "entryhash", 1234, "v1", "sig"))
}

func TestAuditHighWaterV3_ExactByteFormatAndRoundTrip(t *testing.T) {
	t.Parallel()
	cp := &models.AuditCheckpoint{ChainedEvents: 42, HeadID: 7, HeadHash: "abc123", KeyVersion: "v1"}
	for _, tc := range []struct {
		b    auditSealBinding
		want string
	}{
		{auditSealBinding{DeploymentID: "dep-A"}, "v3\x1fdep-A\x1f0\x1f\x1f42\x1f7\x1fabc123\x1fv1\x1fsig"},
		{auditSealBinding{N: 2, Digest: "d1g", DeploymentID: "dep-A"}, "v3\x1fdep-A\x1f2\x1fd1g\x1f42\x1f7\x1fabc123\x1fv1\x1fsig"},
	} {
		val := auditHighWaterValueSealed(cp, tc.b, "sig")
		assert.Equal(t, tc.want, val)
		got, b, sig, ok := parseAuditHighWaterSealed(val)
		require.True(t, ok)
		assert.Equal(t, tc.b, b)
		assert.Equal(t, "sig", sig)
		assert.Equal(t, cp.ChainedEvents, got.ChainedEvents)
		assert.Equal(t, cp.HeadHash, got.HeadHash)
	}
}

// A v3 value whose id could shift a field, or whose seal count and digest
// disagree, is no mark and no anchor (fail closed).
func TestAuditDeploymentV3_MalformedRejected(t *testing.T) {
	t.Parallel()
	for _, val := range []string{
		"v3\x1f\x1f0\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig",      // empty id
		"v3\x1fdep A\x1f0\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig", // bad charset
		"v3\x1f" + strings.Repeat("a", 65) + "\x1f0\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f0\x1fd1g\x1f42\x1f7\x1fh\x1fv1\x1fsig", // digest without seals
		"v3\x1fdep-A\x1f1\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig",    // seals without digest
		"v3\x1fdep-A\x1f-1\x1fd\x1f42\x1f7\x1fh\x1fv1\x1fsig",  // untrusted binding
	} {
		_, _, _, ok := parseAuditHighWaterSealed(val)
		assert.False(t, ok, "%q", val)
	}
	for _, val := range []string{
		"v3\x1f\x1f9\x1fp\x1fe\x1f0\x1fv1\x1fsig",
		"v3\x1fdep/A\x1f9\x1fp\x1fe\x1f0\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f9\x1fp\x1fe\x1f-1\x1fv1\x1fsig",
	} {
		_, ok := parseAuditRetentionAnchor(val)
		assert.False(t, ok, "%q", val)
	}
	a, ok := parseAuditRetentionAnchor(auditRetentionAnchorValueV3("dep-A", 9, "p", "e", 3, "v1", "sig"))
	require.True(t, ok)
	assert.Equal(t, storedRetentionAnchor{layout: "v3", deployment: "dep-A", rowID: 9, prevHash: "p", entryHash: "e", purged: 3, keyVersion: "v1", sig: "sig"}, a)
}

func TestAuditDeploymentBoundText(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "audit trail bound to this deployment (deployment dep-A)", auditDeploymentBoundText("dep-A"))
	assert.Equal(t, "sha256:e11d20f5fc22", auditDeploymentFingerprint("dep-A"))
}
