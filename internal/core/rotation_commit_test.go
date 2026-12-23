package core

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

// commitFakeBackend is a rotation.CommitAwareGenerator that records the order of its
// upstream steps, so a test can assert that the prior credential is deleted only after
// the new value was committed (#5617).
type commitFakeBackend struct {
	name        string
	value       string
	events      []string
	commitErrs  []error // the error each commit call returned
	commitTwice bool    // misbehave: call commit a second time
	skipCommit  bool    // misbehave: finish without committing
	partial     bool    // after a good commit the prior delete fails
	failAfter   bool    // after a good commit return a plain error (no leftover named)
	legacyCalls int
}

func (f *commitFakeBackend) Name() string { return f.name }
func (f *commitFakeBackend) Type() string { return "commitfake" }
func (f *commitFakeBackend) Rotate(context.Context, string, string) error {
	return errors.New("use GenerateUpstream")
}
func (f *commitFakeBackend) GenerateUpstream(context.Context, string) (string, error) {
	f.legacyCalls++
	return f.value, nil
}
func (f *commitFakeBackend) GenerateUpstreamCommit(_ context.Context, _ string, commit func(string) error) error {
	f.events = append(f.events, "create-new")
	if f.skipCommit {
		return nil
	}
	err := commit(f.value)
	f.commitErrs = append(f.commitErrs, err)
	if err != nil {
		f.events = append(f.events, "commit-failed", "delete-new")
		return fmt.Errorf("commit failed, new key removed: %w", err)
	}
	f.events = append(f.events, "commit-ok")
	if f.commitTwice {
		f.commitErrs = append(f.commitErrs, commit(f.value))
	}
	f.events = append(f.events, "delete-old")
	if f.partial {
		return &rotation.PartialRotationError{Value: f.value, Err: errors.New("delete prior failed"), Leftover: []string{"AKIAOLD"}}
	}
	if f.failAfter {
		return errors.New("cleanup failed")
	}
	return nil
}

func commitPolicyCore(t *testing.T, ex rotation.Executor) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	c, db, fixed := rotationExecCore(t)
	pid := uint(1)
	require.NoError(t, db.Create(&models.RotationPolicy{
		ID: 1, Name: "30-day", Scope: "project", ProjectID: &pid, IntervalDays: 30, IsActive: true, CreatedBy: "admin",
	}).Error)
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{ex}))
	seedBackendSecret(t, db, 1, ex.Name(), "app_svc", fixed.Add(-60*24*time.Hour))
	return c, db
}

func versionCount(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	require.NoError(t, db.Model(&models.SecretVersion{}).Where("secret_node_id = ?", 1).Count(&n).Error)
	return n
}

// Store success: the new value is stored, then the prior credential is deleted, and the
// value is stored exactly once.
func TestCommitRotation_AutoStoreSuccess_DeletesOldAfterCommit(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value"}
	c, db := commitPolicyCore(t, fake)

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, []string{"create-new", "commit-ok", "delete-old"}, fake.events)
	assert.Equal(t, 0, fake.legacyCalls, "a commit-aware backend must not be driven through GenerateUpstream")
	assert.Equal(t, int64(2), versionCount(t, db), "the new value is stored exactly once")
}

// Store failure after create: the old key stays, the new one is deleted, the failure is
// surfaced, and the failure is not audited as upstream drift.
func TestCommitRotation_AutoStoreFailure_KeepsOldDeletesNew(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value"}
	c, db := commitPolicyCore(t, fake)
	c.storage = rotationDriftStore(c.storage.(*store.LocalStorage))

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, n, "the rotation did not complete")
	assert.Equal(t, []string{"create-new", "commit-failed", "delete-new"}, fake.events,
		"the prior key is never deleted when the store failed")
	require.Len(t, fake.commitErrs, 1)
	require.Error(t, fake.commitErrs[0])

	var events []models.AuditEvent
	require.NoError(t, db.Where("event_type = ?", EventSecretAutoRotated).Find(&events).Error)
	require.Len(t, events, 1)
	assert.NotContains(t, events[0].Description, "DRIFT", "the prior credential is intact, nothing drifted")
	assert.Contains(t, events[0].Description, "storing it failed")
	assert.NotContains(t, events[0].Description, "simulated storage failure", "no external error text in the audit row")
}

// A backend that calls commit twice must not store twice.
func TestCommitRotation_CommitNeverStoresTwice(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value", commitTwice: true}
	c, db := commitPolicyCore(t, fake)

	_, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	require.Len(t, fake.commitErrs, 2)
	assert.NoError(t, fake.commitErrs[0])
	assert.Error(t, fake.commitErrs[1], "the second commit is refused")
	assert.Equal(t, int64(2), versionCount(t, db), "one stored version, not two")
}

// A backend that finishes without committing stored nothing: fail closed, no store.
func TestCommitRotation_NeverCommittedFailsClosed(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value", skipCommit: true}
	c, db := commitPolicyCore(t, fake)

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, int64(1), versionCount(t, db), "nothing stored")
}

// The prior delete fails after a good commit: the value stays stored once, the rotation is
// flagged incomplete with the leftover id.
func TestCommitRotation_PartialAfterCommit_StoredOnceFlaggedIncomplete(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value", partial: true}
	c, db := commitPolicyCore(t, fake)

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n, "the new credential is stored, as on the legacy partial path")
	assert.Equal(t, int64(2), versionCount(t, db), "stored once, never twice")
	var p models.RotationPolicy
	require.NoError(t, db.First(&p, 1).Error)
	assert.Contains(t, p.LastRotationError, "AKIAOLD")
	assert.NotContains(t, p.LastRotationError, "delete prior failed")
}

// A plain error after a good commit: stored once, incomplete, leftover unknown.
func TestCommitRotation_ErrorAfterCommit_StoredOnceFlaggedIncomplete(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value", failAfter: true}
	c, db := commitPolicyCore(t, fake)

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n, "the new credential is stored")
	assert.Equal(t, int64(2), versionCount(t, db))
	var p models.RotationPolicy
	require.NoError(t, db.First(&p, 1).Error)
	assert.Contains(t, p.LastRotationError, "not reported by the backend")
	assert.NotContains(t, p.LastRotationError, "cleanup failed")
}

// On-demand: store success.
func TestCommitRotation_OnDemandStoreSuccess(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value"}
	c, db := commitPolicyCore(t, fake)

	updated, err := c.RotateSecretOnDemand(context.Background(), 1, []byte("ignored"), 0, "alice")
	require.NoError(t, err)
	require.NotNil(t, updated)
	assert.Equal(t, []string{"create-new", "commit-ok", "delete-old"}, fake.events)
	assert.Equal(t, int64(2), versionCount(t, db))
}

// On-demand: store failure keeps the old key, deletes the new one, returns the store error.
func TestCommitRotation_OnDemandStoreFailure(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value"}
	c, _ := commitPolicyCore(t, fake)
	c.storage = rotationDriftStore(c.storage.(*store.LocalStorage))

	updated, err := c.RotateSecretOnDemand(context.Background(), 1, []byte("ignored"), 0, "alice")
	require.Error(t, err)
	assert.Nil(t, updated)
	assert.Equal(t, []string{"create-new", "commit-failed", "delete-new"}, fake.events)
}

// On-demand: prior delete fails after commit -> value stored once, error returned.
func TestCommitRotation_OnDemandPartialStoresOnceAndErrors(t *testing.T) {
	fake := &commitFakeBackend{name: "cf", value: "new-secret-value", partial: true}
	c, db := commitPolicyCore(t, fake)

	updated, err := c.RotateSecretOnDemand(context.Background(), 1, []byte("ignored"), 0, "alice")
	require.Error(t, err)
	require.NotNil(t, updated, "the stored secret is returned with the error")
	assert.Equal(t, int64(2), versionCount(t, db), "stored once")
}

// Fallback: a backend without the commit method keeps the old order and path.
func TestCommitRotation_LegacyBackendUnchanged(t *testing.T) {
	fake := &fakePartialGenExecutor{name: "legacy", value: "legacy-new-value"}
	c, db := commitPolicyCore(t, fake)

	n, err := c.RunAutoRotation(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "app_svc", fake.gotRef)
	assert.Equal(t, int64(2), versionCount(t, db))
}

// The Manager's contained wrapper must keep the commit capability, or core would silently
// fall back to delete-before-store for aws-iam.
func TestCommitRotation_ManagerKeepsCommitCapability(t *testing.T) {
	m := rotation.NewManager([]rotation.Executor{&commitFakeBackend{name: "cf"}, &fakePartialGenExecutor{name: "legacy"}})
	e, ok := m.Get("cf")
	require.True(t, ok)
	_, isCommit := e.(rotation.CommitAwareGenerator)
	assert.True(t, isCommit)
	l, ok := m.Get("legacy")
	require.True(t, ok)
	_, isCommit = l.(rotation.CommitAwareGenerator)
	assert.False(t, isCommit, "a legacy backend must not start to look commit-aware")
}
