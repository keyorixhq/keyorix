package core

// RESTART-CHAIN-LOWS-1 item 3: the witness refusal of the re-seal accept-loss,
// repair-row and restart-chain share names the command that runs it.

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditWitnessLower_NamesTheReSealingCommand: a restart or a repair is
// never told to "re-run accept-loss" or called "this acceptance".
func TestAuditWitnessLower_NamesTheReSealingCommand(t *testing.T) {
	f := newRestartDiff(t, 5)
	f.c.SetAuditHighWaterWitnessPath(filepath.Join(t.TempDir(), ".audit-highwater-witness"))
	_, _, err := f.c.WriteAuditCheckpoint(f.ctx)
	require.NoError(t, err)
	pre := f.c.sealBinding()
	post := auditSealBinding{N: pre.N + 1, Digest: "another seal list", DeploymentID: pre.DeploymentID}
	for op, what := range map[string]string{"restart-chain": "restart", "repair-row": "repair", "accept-loss": "acceptance"} {
		why := f.c.auditWitnessLowerProblem(op, pre, post, nil, 0, false)
		assert.Contains(t, why, "from before this "+what+",", op)
		assert.Contains(t, why, "re-run "+op+" so the plan shows it", op)
	}
}
