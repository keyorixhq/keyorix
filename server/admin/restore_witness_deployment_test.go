package admin

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// TestRestoreWitness_KeepsDeploymentBinding: the witness a restore writes is
// the archive's high-water mark re-encoded from the manifest's checkpoint. A
// deployment-bound mark is signed over its deployment id, so the re-encoded
// value must keep it or the witness fails verification under the checkpoint
// key (verify-audit: INDETERMINATE) -- the airgap e2e failure.
func TestRestoreWitness_KeepsDeploymentBinding(t *testing.T) {
	key := []byte("checkpoint-key-for-test")
	signed := &auditverify.Checkpoint{
		ChainedEvents: 14, HeadID: 14, HeadHash: "head", KeyVersion: "ack-test", DeploymentID: "dep-0123456789abcdef",
	}
	bundle := &auditverify.ExternalAnchorBundle{
		ChainedEvents: signed.ChainedEvents, HeadID: signed.HeadID, HeadHash: signed.HeadHash, KeyVersion: signed.KeyVersion,
		Signature: auditverify.SignCheckpoint(signed, key), DeploymentID: signed.DeploymentID,
	}

	verifies := func(t *testing.T, encoded string) {
		t.Helper()
		cp, sig, ok := auditverify.ParseHighWater(encoded)
		require.True(t, ok)
		require.Equal(t, signed.DeploymentID, cp.DeploymentID)
		require.True(t, auditverify.HighWaterSigMatches(cp, sig, key), "the written witness must verify under the checkpoint key")
	}

	t.Run("unsealed", func(t *testing.T) {
		verifies(t, checkpointBundleToHighWaterString(bundle))
	})

	t.Run("sealed archive", func(t *testing.T) {
		seal := &auditverify.Seal{Seq: 1}
		bound := *signed
		bound.Seals, bound.SealDigest = 1, seal.Digest()
		sealed := *bundle
		sealed.Signature = auditverify.SignCheckpoint(&bound, key)

		encoded, note, err := archiveSealedHighWater(&sealed, []*auditverify.Seal{seal}, auditCheckpointKey{key: key, version: signed.KeyVersion})
		require.NoError(t, err)
		require.Empty(t, note)
		verifies(t, encoded)
	})
}
