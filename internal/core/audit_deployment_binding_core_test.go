package core

// Deployment binding (#5291) in the server's own readers: a retention
// anchor, a verification state row and a published anchor signed with the
// same key for another deployment are not this server's. The deployment id
// is set by hand (minting it is DEPLOYBIND-2).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func deploymentCoreBackends(t *testing.T, fn func(t *testing.T, c *KeyorixCore)) {
	t.Run("sqlite", func(t *testing.T) {
		c, _, _ := newReanchorTestCore(t)
		fn(t, c)
	})
	t.Run("postgres", func(t *testing.T) {
		c, _ := newPurge4351PostgresCore(t)
		fn(t, c)
	})
}

func setAuditDeployment(c *KeyorixCore, dep string) {
	c.auditSealMu.Lock()
	c.auditDeploymentID = dep
	c.auditSealMu.Unlock()
}

func TestAuditDeploymentBinding_RetentionAnchorOfAnotherDeploymentIgnored(t *testing.T) {
	deploymentCoreBackends(t, func(t *testing.T, c *KeyorixCore) {
		ctx := context.Background()
		load := func() bool {
			a, err := c.loadAuditRetentionAnchor(ctx)
			require.NoError(t, err)
			return a != nil
		}
		setAuditDeployment(c, "dep-A")
		require.NoError(t, c.persistAuditRetentionAnchor(ctx, c.storage, 5, "prev", "entry", 4, nil, 0))
		assert.True(t, load(), "this deployment's anchor")
		setAuditDeployment(c, "dep-B")
		assert.False(t, load(), "an anchor of another deployment is no seed point")
		setAuditDeployment(c, "")
		assert.False(t, load(), "a v3 anchor on an unbound server")

		require.NoError(t, c.persistAuditRetentionAnchor(ctx, c.storage, 5, "prev", "entry", 4, nil, 0))
		assert.True(t, load(), "a v2 anchor on an unbound server")
		setAuditDeployment(c, "dep-A")
		assert.False(t, load(), "a pre-binding anchor on a bound server")
	})
}

func TestAuditDeploymentBinding_StateRowOfAnotherDeploymentUntrusted(t *testing.T) {
	deploymentCoreBackends(t, func(t *testing.T, c *KeyorixCore) {
		ctx := context.Background()
		logChainedEvent(t, c, "secret.read", c.now())
		setAuditDeployment(c, "dep-A")
		require.NoError(t, c.saveAuditVerifyState(ctx, &auditVerifyState{Gen: 1}))
		_, reason, err := c.loadAuditVerifyState(ctx)
		require.NoError(t, err)
		require.Empty(t, reason)

		setAuditDeployment(c, "dep-B")
		_, reason, err = c.loadAuditVerifyState(ctx)
		require.NoError(t, err)
		assert.Contains(t, reason, "is bound to deployment "+auditDeploymentFingerprint("dep-A")+", this server to "+auditDeploymentFingerprint("dep-B"))
		assert.NotContains(t, reason, "dep-A")
	})
}

func TestAuditDeploymentBinding_PublishedAnchorOfAnotherDeploymentRefused(t *testing.T) {
	deploymentCoreBackends(t, func(t *testing.T, c *KeyorixCore) {
		e := logChainedEvent(t, c, "secret.read", c.now())
		cp := &models.AuditCheckpoint{ChainedEvents: 1, HeadID: e.ID, HeadHash: e.EntryHash, KeyVersion: "v1"}
		sign := func(dep string) {
			var err error
			cp.Signature, err = c.signCheckpointUnder(cp, auditSealBinding{DeploymentID: dep})
			require.NoError(t, err)
		}

		setAuditDeployment(c, "dep-A")
		sign("dep-A")
		a := c.auditAnchorOf(cp)
		require.Equal(t, "dep-A", a.DeploymentID)
		assert.Equal(t, 0, c.auditAnchorSeals(&a, nil))

		forged := a
		forged.DeploymentID = "dep-B"
		assert.Equal(t, -1, c.auditAnchorSeals(&forged, nil), "a relabelled anchor")

		setAuditDeployment(c, "dep-B")
		assert.Equal(t, -1, c.auditAnchorSeals(&a, nil), "an anchor of another deployment")

		// One from before the binding authenticates under its own form only.
		sign("")
		pre := c.auditAnchorOf(cp)
		pre.DeploymentID = ""
		assert.Equal(t, 0, c.auditAnchorSeals(&pre, nil))
		pre.DeploymentID = "dep-B"
		assert.Equal(t, -1, c.auditAnchorSeals(&pre, nil), "a pre-binding signature relabelled as bound")
	})
}
