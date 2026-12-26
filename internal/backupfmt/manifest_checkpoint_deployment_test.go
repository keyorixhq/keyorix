package backupfmt

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// TestManifestCheckpoint_CarriesDeploymentID: a deployment-bound (v3) high-water
// mark is signed over its deployment id, so the manifest's checkpoint must name
// it. Without it `admin restore` re-encodes the mark as an unbound one and the
// witness file it writes no longer verifies under the checkpoint key.
func TestManifestCheckpoint_CarriesDeploymentID(t *testing.T) {
	const dep = "dep-0123456789abcdef"
	key := []byte("checkpoint-key-for-test")
	cp := &auditverify.Checkpoint{ChainedEvents: 5, HeadID: 5, HeadHash: "archivehead", KeyVersion: "ack-test", DeploymentID: dep}
	hw := auditverify.EncodeHighWater(cp, auditverify.SignCheckpoint(cp, key))

	m, err := writeBackupModels(openTestDB(t), testSeedModels(), 1, hw, testManifestKey(), nil, nil, &bytes.Buffer{})
	require.NoError(t, err)
	require.NotNil(t, m.Checkpoint)
	require.Equal(t, dep, m.Checkpoint.DeploymentID)

	// The manifest's fields rebuild a mark whose signature still verifies.
	back := &auditverify.Checkpoint{
		ChainedEvents: m.Checkpoint.ChainedEvents, HeadID: m.Checkpoint.HeadID, HeadHash: m.Checkpoint.HeadHash,
		KeyVersion: m.Checkpoint.KeyVersion, DeploymentID: m.Checkpoint.DeploymentID,
	}
	require.True(t, auditverify.HighWaterSigMatches(back, m.Checkpoint.Signature, key))
}
