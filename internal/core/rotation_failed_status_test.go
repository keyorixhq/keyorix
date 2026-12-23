// rotation_failed_status_test.go — last_rotation_failed is reported only for a secret the
// scheduler actually attempted, and a failure under a policy is not erased by a later success
// under the same policy in the same run (REVIEW-5840-DEEP-1 M1, M2).
package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestEvaluateRotationPolicies_LastRotationFailedOnlyForAttemptedSecrets(t *testing.T) {
	c, db, now := newRotationReminderCore(t)
	ctx := context.Background()
	// Secret 10 (fixture): overdue, AutoRotate=false, rotated by hand, never attempted.
	require.NoError(t, db.Create(&models.SecretNode{
		ID: 11, Name: "auto-overdue", ProjectID: 1, EnvironmentID: 2, Type: "password",
		AutoRotate: true, CreatedAt: now.AddDate(0, 0, -100),
	}).Error)
	require.NoError(t, db.Create(&models.SecretNode{
		ID: 12, Name: "auto-approaching", ProjectID: 1, EnvironmentID: 2, Type: "password",
		AutoRotate: true, CreatedAt: now.AddDate(0, 0, -25),
	}).Error)
	require.NoError(t, db.Model(&models.RotationPolicy{}).Where("name = ?", "30-day").
		Updates(map[string]any{"rotation_state": RotationStateFailed, "last_state_at": now.Add(-time.Hour)}).Error)

	evals, err := c.EvaluateRotationPolicies(ctx, nil, nil)
	require.NoError(t, err)
	got := map[uint]*RotationPolicyEvaluation{}
	for _, e := range evals {
		got[e.SecretID] = e
	}
	require.Len(t, got, 3)
	assert.True(t, got[11].LastRotationFailed, "an overdue AutoRotate secret was attempted and failed")
	assert.True(t, got[10].IsOverdue)
	assert.False(t, got[10].LastRotationFailed, "the scheduler never attempts an AutoRotate=false secret")
	assert.True(t, got[12].IsApproaching)
	assert.False(t, got[12].LastRotationFailed, "the scheduler never attempts a secret that is not due yet")
}

// refFailingExecutor fails Rotate for one ref and succeeds for every other.
type refFailingExecutor struct{ failRef string }

func (f *refFailingExecutor) Name() string { return "pg" }
func (f *refFailingExecutor) Type() string { return "fake" }
func (f *refFailingExecutor) Rotate(_ context.Context, ref, _ string) error {
	if ref == f.failRef {
		return errors.New("upstream refused")
	}
	return nil
}

func TestRunAutoRotation_FailureUnderPolicySurvivesLaterSuccess(t *testing.T) {
	c, db, fixed := rotationExecCore(t)
	pid := uint(1)
	require.NoError(t, db.Create(&models.RotationPolicy{
		ID: 1, Name: "30-day", Scope: "project", ProjectID: &pid, IntervalDays: 30, IsActive: true, CreatedBy: "admin",
	}).Error)
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{&refFailingExecutor{failRef: "bad_svc"}}))
	ctx := context.Background()
	// Both due under policy 1, no dependency edge: one flat wave in ID order, so the failing
	// secret 1 rotates before the succeeding secret 2.
	seedBackendSecret(t, db, 1, "pg", "bad_svc", fixed.Add(-60*24*time.Hour))
	seedBackendSecret(t, db, 2, "pg", "good_svc", fixed.Add(-60*24*time.Hour))
	require.NoError(t, db.Model(&models.SecretNode{}).Where("id = ?", 2).Update("name", "upstream-cred-2").Error)

	n, err := c.RunAutoRotation(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n, "secret 2 rotated, secret 1 failed")

	info, err := c.GetRotationState(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, RotationStateFailed, info.State, "a failure in this run wins over a later success under the same policy")
	assert.NotContains(t, info.LastRotationError, "upstream refused", "the re-stamp carries no upstream text")

	evals, err := c.EvaluateRotationPolicies(ctx, nil, nil)
	require.NoError(t, err)
	require.Len(t, evals, 1, "the rotated secret is no longer overdue")
	assert.Equal(t, uint(1), evals[0].SecretID)
	assert.True(t, evals[0].LastRotationFailed, "the failed secret reads FAILED, not merely overdue")
}
