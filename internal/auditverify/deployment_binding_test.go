package auditverify_test

// Deployment binding (#5291) on SQLite and Postgres. Every fixture is written
// by hand (no mint code exists yet, DEPLOYBIND-2): the marker event through
// the store's own chained append, the audit_deployment_id row, and v3 (or v2)
// checkpoints, high-water marks, retention anchors and state rows signed with
// this package's exported signers under the same key, as two deployments that
// share the key files would.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const (
	depA = "dep-A"
	depB = "dep-B"
)

type depEnv struct {
	t     *testing.T
	ctx   context.Context
	db    *gorm.DB
	log   func(ctx context.Context, e *models.AuditEvent) error
	open  func() *auditverify.DB
	other func() depEnv // a second deployment on the same backend and key
	local *store.LocalStorage
}

// onBothBackends runs fn on SQLite and, when KEYORIX_TEST_PG_DSN is set, on
// Postgres.
func onBothBackends(t *testing.T, fn func(t *testing.T, e depEnv)) {
	var lite, pg func(t *testing.T) depEnv
	lite = func(t *testing.T) depEnv {
		f := newDiffFixture(t)
		return depEnv{t: t, ctx: f.ctx, db: f.db, log: f.local.LogAuditEvent, open: f.openIndependent, other: func() depEnv { return lite(t) }, local: f.local}
	}
	pg = func(t *testing.T) depEnv {
		f := newPGFixture(t)
		return depEnv{t: t, ctx: f.ctx, db: f.db, log: f.local.LogAuditEvent, open: f.openIndependent, other: func() depEnv { return pg(t) }, local: f.local}
	}
	t.Run("sqlite", func(t *testing.T) { fn(t, lite(t)) })
	t.Run("postgres", func(t *testing.T) { fn(t, pg(t)) })
}

func (e depEnv) event(typ, desc string) {
	e.t.Helper()
	tr := true
	require.NoError(e.t, e.log(e.ctx, &models.AuditEvent{EventType: typ, Description: desc, Success: &tr,
		EventTime: time.Now().UTC().Truncate(time.Second), ActorType: "user"}))
}

func (e depEnv) events(n int) {
	for i := range n {
		e.event("secret.read", fmt.Sprintf("event %d", i))
	}
}

func (e depEnv) marker(dep string) {
	e.event("system.audit_deployment_bound", "audit trail bound to this deployment (deployment "+dep+")")
}

func (e depEnv) setMeta(key, val string) {
	e.t.Helper()
	require.NoError(e.t, e.db.Save(&models.SystemMetadata{Key: key, Value: val}).Error)
}

func (e depEnv) deleteMeta(key string) {
	e.t.Helper()
	require.NoError(e.t, e.db.Delete(&models.SystemMetadata{Key: key}).Error)
}

// checkpoint signs the head under dep (v3 when set, else v1), stores it as
// the newest checkpoint and the high-water mark, and returns it as an anchor.
func (e depEnv) checkpoint(dep string) *auditverify.ExternalAnchorBundle {
	e.t.Helper()
	db := e.open()
	_, head, _, _, _, err := db.EventRange(e.ctx)
	require.NoError(e.t, err)
	hash, _, err := db.AuditEntryHashByID(e.ctx, head)
	require.NoError(e.t, err)
	cp := &auditverify.Checkpoint{ChainedEvents: int64(head), HeadID: head, HeadHash: hash, KeyVersion: "v1", DeploymentID: dep} //nolint:gosec // small test id
	cp.Signature = auditverify.SignCheckpoint(cp, fixedCheckpointKey)
	require.NoError(e.t, e.db.Create(&models.AuditCheckpoint{ChainedEvents: cp.ChainedEvents, HeadID: uint(head), HeadHash: hash,
		KeyVersion: "v1", Signature: cp.Signature}).Error)
	e.setMeta("audit_checkpoint_highwater", auditverify.EncodeHighWater(cp, cp.Signature))
	return &auditverify.ExternalAnchorBundle{ChainedEvents: cp.ChainedEvents, HeadID: head, HeadHash: hash, KeyVersion: "v1",
		Signature: cp.Signature, DeploymentID: dep}
}

// bound builds a trail bound to dep: events, the marker, more events, the id
// row and a v3 checkpoint.
func (e depEnv) bound(dep string) *auditverify.ExternalAnchorBundle {
	e.events(3)
	e.marker(dep)
	e.events(2)
	e.setMeta(auditverify.DeploymentIDKey, dep)
	return e.checkpoint(dep)
}

func (e depEnv) verify(o auditverify.Options) *auditverify.Result {
	e.t.Helper()
	o.CheckpointKey = fixedCheckpointKey
	r, err := auditverify.Verify(e.ctx, e.open(), o)
	require.NoError(e.t, err)
	return r
}

// requireBroken asserts BROKEN with want in the reason, and that the reason
// names no deployment id beyond its fingerprint.
func requireDepBroken(t *testing.T, r *auditverify.Result, want string) {
	t.Helper()
	require.Equal(t, auditverify.VerdictBroken, r.Verdict, r.Reason)
	assert.Contains(t, r.Reason, want)
	assert.NotContains(t, r.Reason, depA)
	assert.NotContains(t, r.Reason, depB)
}

func TestDeploymentBinding_BoundTrailVerifies(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.bound(depA)
		r := e.verify(auditverify.Options{})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		assert.Equal(t, auditverify.DeploymentStatus{Bound: true, MarkerEventID: 4, Fingerprint: auditverify.DeploymentFingerprint(depA), Expected: "unpinned"}, r.Deployment)
		assert.Contains(t, fmt.Sprint(r.NotProven), "(unpinned)")

		r = e.verify(auditverify.Options{DeploymentID: depA})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		assert.Equal(t, "pinned", r.Deployment.Expected)

		requireDepBroken(t, e.verify(auditverify.Options{DeploymentID: depB}), "another deployment's trail")
	})
}

// Two deployments with the same key files: each one's artifacts read BROKEN
// on the other.
func TestDeploymentBinding_CrossedDeploymentsBroken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.bound(depA)
		b := e.other()
		anchorB := b.bound(depB)

		requireDepBroken(t, e.verify(auditverify.Options{ExternalAnchor: anchorB}), "the externally-held anchor is bound to deployment")

		// The bundle without its id names the v2 form, which B never signed.
		stripped := *anchorB
		stripped.DeploymentID = ""
		r := e.verify(auditverify.Options{ExternalAnchor: &stripped})
		assert.False(t, r.ExternalAnchor.Authenticated)

		hw, _, err := b.open().GetSystemMetadata(b.ctx, "audit_checkpoint_highwater")
		require.NoError(t, err)
		e.setMeta("audit_checkpoint_highwater", hw)
		requireDepBroken(t, e.verify(auditverify.Options{}), "the audit high-water mark is bound to deployment")
	})
}

// A pre-binding (v2) checkpoint and high-water mark put back after the
// marker read BROKEN, and so does a v2 newest checkpoint under a v3 mark.
func TestDeploymentBinding_V2ReplayAfterMarkerBroken(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.bound(depA)
		e.events(1)
		v2 := e.checkpoint("")
		requireDepBroken(t, e.verify(auditverify.Options{}), "downgrade")

		cp := &auditverify.Checkpoint{ChainedEvents: v2.ChainedEvents, HeadID: v2.HeadID, HeadHash: v2.HeadHash, KeyVersion: "v1", DeploymentID: depA}
		e.setMeta("audit_checkpoint_highwater", auditverify.EncodeHighWater(cp, auditverify.SignCheckpoint(cp, fixedCheckpointKey)))
		requireDepBroken(t, e.verify(auditverify.Options{}), "audit checkpoint #2 is not bound to a deployment")
	})
}

// An anchor from before the binding is still cross-checked, with a warning,
// and never clears a finding.
func TestDeploymentBinding_PreV3AnchorWarnsOnly(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.events(3)
		old := e.checkpoint("")
		e.marker(depA)
		e.events(2)
		e.setMeta(auditverify.DeploymentIDKey, depA)
		e.checkpoint(depA)

		r := e.verify(auditverify.Options{ExternalAnchor: old})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		assert.True(t, r.ExternalAnchor.Authenticated)
		assert.Contains(t, fmt.Sprint(r.NotProven), "carries no deployment id")

		e.deleteMeta(auditverify.DeploymentIDKey)
		requireDepBroken(t, e.verify(auditverify.Options{ExternalAnchor: old}), "audit_deployment_id row is missing")
	})
}

func TestDeploymentBinding_UnboundTrail(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.events(5)
		e.checkpoint("")
		r := e.verify(auditverify.Options{})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		assert.False(t, r.Deployment.Bound)
		assert.Contains(t, fmt.Sprint(r.NotProven), "not bound to a deployment")

		requireDepBroken(t, e.verify(auditverify.Options{DeploymentID: depA}), "not bound to any deployment")

		// Any v3 artifact on an unbound trail: the marker was removed, or the
		// artifact is another deployment's.
		anchorA := e.other().bound(depA)
		requireDepBroken(t, e.verify(auditverify.Options{ExternalAnchor: anchorA}), "holds no deployment binding")
		e.events(1)
		e.checkpoint(depA)
		requireDepBroken(t, e.verify(auditverify.Options{}), "holds no deployment binding")
	})
}

// The marker and the id row are checked without the key: both live in the
// database, the marker in the hash chain.
func TestDeploymentBinding_MarkerAndRow(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.bound(depA)
		e.setMeta(auditverify.DeploymentIDKey, depB)
		requireDepBroken(t, e.verify(auditverify.Options{}), "the audit_deployment_id row names deployment")
		e.deleteMeta(auditverify.DeploymentIDKey)
		r, err := auditverify.Verify(e.ctx, e.open(), auditverify.Options{})
		require.NoError(t, err)
		requireDepBroken(t, r, "audit_deployment_id row is missing")

		u := e.other()
		u.events(2)
		u.event("system.audit_deployment_bound", "audit trail bound to this deployment")
		requireDepBroken(t, u.verify(auditverify.Options{}), "names no readable deployment id")
	})
}

// The retention anchor binds a trail whose marker a purge removed; one of
// another deployment reads BROKEN.
func TestDeploymentBinding_RetentionAnchor(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		restart := func(dep string) string { // a restart anchor at row 1 (#4351)
			return auditverify.EncodeRetentionAnchorV3(dep, 1, "", "", 0, "v1",
				auditverify.SignRetentionAnchorV3(dep, 1, "", "", 0, "v1", fixedCheckpointKey))
		}
		e.events(4)
		e.setMeta(auditverify.DeploymentIDKey, depA)
		e.setMeta("audit_retention_anchor", restart(depA))
		e.checkpoint(depA)
		r := e.verify(auditverify.Options{DeploymentID: depA})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		assert.True(t, r.Deployment.Bound)
		assert.Zero(t, r.Deployment.MarkerEventID)

		b := e.other()
		b.bound(depA)
		b.setMeta("audit_retention_anchor", restart(depB))
		requireDepBroken(t, b.verify(auditverify.Options{}), "the signed retention anchor is bound to deployment")
	})
}

// A verification state row of another (or no) deployment reads BROKEN on a
// bound trail.
func TestDeploymentBinding_StateRow(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		e.bound(depA)
		state := func(dep string) string {
			payload := fmt.Appendf(nil, `{"audit_head":6,"placed":true,"deployment_id":%q}`, dep)
			mac := hmac.New(sha256.New, fixedCheckpointKey)
			mac.Write([]byte("auditverify-state-v1\x00"))
			mac.Write(payload)
			return "avs-v1\x1f" + base64.RawURLEncoding.EncodeToString(payload) + "\x1f" + hex.EncodeToString(mac.Sum(nil))
		}
		e.setMeta("audit_verification_state", state(depA))
		r := e.verify(auditverify.Options{})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		e.setMeta("audit_verification_state", state(depB))
		requireDepBroken(t, e.verify(auditverify.Options{}), "verification state row is bound to deployment")
		e.setMeta("audit_verification_state", state(""))
		requireDepBroken(t, e.verify(auditverify.Options{}), "verification state row is not bound to a deployment")
	})
}

// The host's witness file of another deployment, or of a bound one beside an
// unbound database, reads BROKEN.
func TestDeploymentBinding_WitnessOfAnotherDeployment(t *testing.T) {
	onBothBackends(t, func(t *testing.T, e depEnv) {
		a := e.bound(depA)
		witness := func(dep string) string {
			cp := &auditverify.Checkpoint{ChainedEvents: a.ChainedEvents, HeadID: a.HeadID, HeadHash: a.HeadHash, KeyVersion: "v1", DeploymentID: dep}
			p := filepath.Join(t.TempDir(), "witness")
			require.NoError(t, os.WriteFile(p, []byte(auditverify.EncodeHighWater(cp, auditverify.SignCheckpoint(cp, fixedCheckpointKey))), 0o600))
			return p
		}
		r := e.verify(auditverify.Options{WitnessPath: witness(depA)})
		require.Equal(t, auditverify.VerdictValid, r.Verdict, r.Reason)
		requireDepBroken(t, e.verify(auditverify.Options{WitnessPath: witness(depB)}), "the database to sha256:")

		u := e.other()
		u.events(6)
		u.checkpoint("")
		requireDepBroken(t, u.verify(auditverify.Options{WitnessPath: witness(depA)}), "the database to none")
	})
}
