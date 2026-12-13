package auditverify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeploymentV3_ExactByteFormat pins the v3 (deployment-bound) forms; the
// same strings are pinned in internal/core's
// audit_deployment_binding_format_test.go (INV-AUDITVERIFY-03).
func TestDeploymentV3_ExactByteFormat(t *testing.T) {
	cp := &Checkpoint{ChainedEvents: 42, HeadID: 7, HeadHash: "abc123", KeyVersion: "v1"}
	assert.Equal(t, "v3\x00dep-A\x000\x00\x0042\x007\x00abc123\x00v1",
		checkpointCanonical(cp.bound(sealBinding{DeploymentID: "dep-A"})))
	assert.Equal(t, "v3\x00dep-A\x002\x00d1g\x0042\x007\x00abc123\x00v1",
		checkpointCanonical(cp.bound(sealBinding{N: 2, Digest: "d1g", DeploymentID: "dep-A"})))
	assert.Equal(t, "v1\x0042\x007\x00abc123\x00v1", checkpointCanonical(cp))

	assert.Equal(t, "retanchor-v3\x00dep-A\x009\x00prevhash\x00entryhash\x001234\x00v1",
		retentionAnchorCanonicalV3("dep-A", 9, "prevhash", "entryhash", 1234, "v1"))
	assert.Equal(t, "v3\x1fdep-A\x1f9\x1fprevhash\x1fentryhash\x1f1234\x1fv1\x1fsig",
		EncodeRetentionAnchorV3("dep-A", 9, "prevhash", "entryhash", 1234, "v1", "sig"))

	assert.Equal(t, "v3\x1fdep-A\x1f0\x1f\x1f42\x1f7\x1fabc123\x1fv1\x1fsig",
		EncodeHighWater(cp.bound(sealBinding{DeploymentID: "dep-A"}), "sig"))
	assert.Equal(t, "v3\x1fdep-A\x1f2\x1fd1g\x1f42\x1f7\x1fabc123\x1fv1\x1fsig",
		EncodeHighWater(cp.bound(sealBinding{N: 2, Digest: "d1g", DeploymentID: "dep-A"}), "sig"))

	assert.Equal(t, "sha256:e11d20f5fc22", DeploymentFingerprint("dep-A"))
	dep, ok := deploymentFromMarker("audit trail bound to this deployment (deployment dep-A)")
	require.True(t, ok)
	assert.Equal(t, "dep-A", dep)
}

func TestDeploymentV3_RoundTripAndMalformed(t *testing.T) {
	key := []byte("test-key-0123456789012345678901")
	cp := (&Checkpoint{ChainedEvents: 42, HeadID: 7, HeadHash: "abc123", KeyVersion: "v1"}).bound(sealBinding{N: 1, Digest: "d", DeploymentID: "dep-A"})
	got, sig, ok := ParseHighWater(EncodeHighWater(cp, SignCheckpoint(cp, key)))
	require.True(t, ok)
	assert.Equal(t, "dep-A", got.DeploymentID)
	got.Signature = sig
	assert.True(t, CheckpointSignatureValid(got, key))
	// The same signature under another deployment does not authenticate.
	assert.False(t, CheckpointSignatureValid(got.bound(sealBinding{N: 1, Digest: "d", DeploymentID: "dep-B"}), key))
	assert.False(t, CheckpointSignatureValid(got.bound(sealBinding{N: 1, Digest: "d"}), key))

	for _, val := range []string{
		"v3\x1f\x1f0\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig",
		"v3\x1fdep A\x1f0\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f0\x1fd1g\x1f42\x1f7\x1fh\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f1\x1f\x1f42\x1f7\x1fh\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f-1\x1fd\x1f42\x1f7\x1fh\x1fv1\x1fsig",
	} {
		_, _, ok := ParseHighWater(val)
		assert.False(t, ok, "%q", val)
	}

	val := EncodeRetentionAnchorV3("dep-A", 9, "p", "e", 3, "v1", SignRetentionAnchorV3("dep-A", 9, "p", "e", 3, "v1", key))
	a, ok := ParseRetentionAnchorValue(val)
	require.True(t, ok)
	assert.Equal(t, "v3", a.Layout)
	assert.Equal(t, "dep-A", a.DeploymentID)
	assert.True(t, a.SigMatches(key))
	a.DeploymentID = "dep-B"
	assert.False(t, a.SigMatches(key))
	for _, val := range []string{
		"v3\x1f\x1f9\x1fp\x1fe\x1f0\x1fv1\x1fsig",
		"v3\x1fdep/A\x1f9\x1fp\x1fe\x1f0\x1fv1\x1fsig",
		"v3\x1fdep-A\x1f9\x1fp\x1fe\x1f-1\x1fv1\x1fsig",
	} {
		_, ok := ParseRetentionAnchorValue(val)
		assert.False(t, ok, "%q", val)
	}
}
