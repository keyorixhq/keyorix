package admin

// ADR-134 §10.1 rule 6, §10.2 rows 19-20 on SQLite and PostgreSQL: a trail
// restarted by the real restart-chain plan and --confirm under the checkpoint
// key the install's passphrase derives, then stopped before step 4 (its
// verification state removed, as a crash leaves it). The purge refuses here;
// rotate-kek and migrate-provider in restart_unfinished_keychange_test.go.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const restartUnfinishedTestDep = "dep-restart-unfinished"

// runRestartChain is restartChain on e's source after the lock, the key
// derivation and the recovery-key check, with the current flags.
func (e *raEnv) runRestartChain(t *testing.T) (string, error) {
	t.Helper()
	id, err := restartChainFlags()
	if err != nil {
		return "", err
	}
	id.RecoveryKeyGeneration = 1
	configPathFlag = e.srcCfgPath
	cfg, err := loadConfig()
	require.NoError(t, err)
	db, witness, err := openRestartChainDB(cfg)
	require.NoError(t, err)
	defer db.Close() //nolint:errcheck
	return captureStdout(t, func() error {
		return restartChain(context.Background(), db, e.ckptKey, restartChainTarget{st: e.st, kid: e.keyVersion(t), witness: witness}, id)
	})
}

// unfinishedRestart binds the trail to a deployment, certifies 9 events,
// rewrites the 5th behind keyorix's back, restarts the chain through the
// plan and --confirm with the step-4 verification state write failing. It
// returns the record digest.
func (e *raEnv) unfinishedRestart(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ok := true
	logEvent := func(typ, desc string) {
		require.NoError(t, e.st.LogAuditEvent(ctx, &models.AuditEvent{EventType: typ, Description: desc, Success: &ok,
			ActorType: "user", EventTime: time.Now().UTC().Truncate(time.Second)}))
	}
	e.events(t, 3)
	logEvent("system.audit_deployment_bound", "audit trail bound to this deployment (deployment "+restartUnfinishedTestDep+")")
	e.events(t, 5)
	require.NoError(t, e.st.SetSystemMetadata(ctx, auditverify.DeploymentIDKey, restartUnfinishedTestDep))
	e.checkpoint(t)

	raw := e.srcDB(t)
	var ids []uint
	require.NoError(t, raw.Model(&models.AuditEvent{}).Order("id").Pluck("id", &ids).Error)
	require.GreaterOrEqual(t, len(ids), 9)
	forged := ids[4]
	require.NoError(t, raw.Exec("UPDATE audit_events SET description = ? WHERE id = ?", "forged", forged).Error)

	resetRestartChainFlags(t)
	restartChainSetFlags(uint64(forged))
	out, err := e.runRestartChain(t)
	require.Error(t, err, "the plan run writes nothing")
	m := restartPlanDigestRE.FindStringSubmatch(out)
	require.Len(t, m, 2, out)
	restartChainConfirm, restartChainPlanDigest = true, m[1]
	// The run crashes at step 4 (the database refuses the verification state),
	// so no completion event is written: the restart is unfinished.
	drop := e.lowsFailStep(t, "verify-state")
	out, err = e.runRestartChain(t)
	require.Error(t, err, out)
	drop()
	resetRestartChainFlags(t)

	var row models.SystemMetadata
	require.NoError(t, raw.Where("key = ?", "audit_seals").First(&row).Error)
	recs, err := auditverify.ParseSeals(row.Value)
	require.NoError(t, err)
	require.Len(t, recs, 1)
	digest := recs[0].Digest()

	p, err := e.c.AuditSegmentRestartUnfinished(ctx)
	require.NoError(t, err)
	require.NotNil(t, p, "the restart must read unfinished")
	require.Equal(t, digest, p.Digest)
	return digest
}

// resumeRestart completes the unfinished restart with --resume-seal.
func (e *raEnv) resumeRestart(t *testing.T, digest string) {
	t.Helper()
	resetRestartChainFlags(t)
	restartChainRecoveryKey, restartChainResumeSeal = "-", digest
	out, err := e.runRestartChain(t)
	require.NoError(t, err, out)
	require.Contains(t, out, "Resumed: segment restart seal #1")
	resetRestartChainFlags(t)
}

func (e *raEnv) auditRows(t *testing.T) int64 {
	t.Helper()
	var n int64
	require.NoError(t, e.srcDB(t).Model(&models.AuditEvent{}).Count(&n).Error)
	return n
}

// requireRestartUnfinishedRefusal: err is the unfinished-restart refusal
// naming digest.
func requireRestartUnfinishedRefusal(t *testing.T, err error, digest string) {
	t.Helper()
	require.Error(t, err, "the operation must be refused while the restart is unfinished")
	t.Logf("refusal: %v", err)
	assert.Contains(t, err.Error(), "segment restart #1 is unfinished")
	assert.Contains(t, err.Error(), "--resume-seal "+digest)
}

func TestAuditPurge_WhileRestartUnfinished_Refused(t *testing.T) {
	raRun(t, func(t *testing.T, e *raEnv) {
		digest := e.unfinishedRestart(t)
		// Every row is older than the cutoff: an unguarded purge removes them.
		e.c.SetClockForTesting(func() time.Time { return time.Now().AddDate(0, 0, 60) })
		before := e.auditRows(t)

		_, err := e.c.PurgeAuditLogs(context.Background(), core.AuditLogRetentionConfig{RetentionDays: 30})
		requireRestartUnfinishedRefusal(t, err, digest)
		assert.Equal(t, before, e.auditRows(t), "the refused purge deleted nothing")

		e.resumeRestart(t, digest)
		res, err := e.c.PurgeAuditLogs(context.Background(), core.AuditLogRetentionConfig{RetentionDays: 30})
		require.NoError(t, err, "after --resume-seal the purge runs")
		assert.Positive(t, res.DeletedCount)
	})
}
