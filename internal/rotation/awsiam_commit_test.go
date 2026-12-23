package rotation

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commitFakeIAM records every IAM call and every commit in ONE ordered log, so a test can
// assert what happened before and after the commit (#5617).
type commitFakeIAM struct {
	keys      []iamtypes.AccessKeyMetadata
	createErr error
	deleteErr map[string]error // per key id
	calls     []string         // "delete:<id>" / "create" / "commit"
}

func (f *commitFakeIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: f.keys}, nil
}

func (f *commitFakeIAM) CreateAccessKey(context.Context, *iam.CreateAccessKeyInput, ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error) {
	f.calls = append(f.calls, "create")
	if f.createErr != nil {
		return nil, f.createErr
	}
	return &iam.CreateAccessKeyOutput{AccessKey: &iamtypes.AccessKey{
		AccessKeyId: aws.String("AKIANEW"), SecretAccessKey: aws.String("placeholder-secret"),
	}}, nil
}

func (f *commitFakeIAM) DeleteAccessKey(_ context.Context, in *iam.DeleteAccessKeyInput, _ ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error) {
	id := aws.ToString(in.AccessKeyId)
	f.calls = append(f.calls, "delete:"+id)
	if err := f.deleteErr[id]; err != nil {
		return nil, err
	}
	return &iam.DeleteAccessKeyOutput{}, nil
}

func commitExec(f *commitFakeIAM) *AWSIAMExecutor {
	e := NewAWSIAMExecutor("aws-commit", "us-east-1", []string{"svc-"})
	e.newClient = func(context.Context) (iamAPI, error) { return f, nil }
	return e
}

// run drives GenerateUpstreamCommit; commitErr is what the commit callback returns.
func (f *commitFakeIAM) run(e *AWSIAMExecutor, commitErr error) (stored []string, err error) {
	err = e.GenerateUpstreamCommit(context.Background(), "svc-app", func(v string) error {
		f.calls = append(f.calls, "commit")
		stored = append(stored, v)
		return commitErr
	})
	return stored, err
}

func oneActiveKey() []iamtypes.AccessKeyMetadata {
	return []iamtypes.AccessKeyMetadata{evictKey("AKIAOLD", iamtypes.StatusTypeActive)}
}

// Below the cap: create, commit, and only then delete the prior key.
func TestAWSIAMCommit_BelowCap_CreateCommitThenDeletePrior(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey()}
	stored, err := f.run(commitExec(f), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:AKIAOLD"}, f.calls)
	require.Len(t, stored, 1)
	assert.Contains(t, stored[0], `"access_key_id":"AKIANEW"`)
}

// Commit failure: the prior key is never deleted, only the new key is, and the commit error
// stays reachable through errors.Is.
func TestAWSIAMCommit_CommitFailure_DeletesOnlyNewKey(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey()}
	boom := errors.New("store down")
	_, err := f.run(commitExec(f), boom)
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
	assert.Equal(t, []string{"create", "commit", "delete:AKIANEW"}, f.calls)
}

// Commit failure and the rollback delete fails too: the error names the orphaned new key,
// still wraps the commit error, and no prior key was touched.
func TestAWSIAMCommit_CommitFailure_RollbackDeleteFails_NamesOrphan(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey(), deleteErr: map[string]error{"AKIANEW": errors.New("AccessDenied")}}
	boom := errors.New("store down")
	_, err := f.run(commitExec(f), boom)
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
	assert.Contains(t, err.Error(), "AKIANEW")
	assert.Equal(t, []string{"create", "commit", "delete:AKIANEW"}, f.calls)
}

// Create failure: commit is never called and nothing is deleted.
func TestAWSIAMCommit_CreateFailure_NoCommitNoDelete(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey(), createErr: errors.New("LimitExceeded")}
	stored, err := f.run(commitExec(f), nil)
	require.Error(t, err)
	assert.Empty(t, stored)
	assert.Equal(t, []string{"create"}, f.calls)
}

// Prior delete fails after a good commit: the value stays committed, the error is the
// classified partial error naming the leftover, and the commit ran exactly once.
func TestAWSIAMCommit_PriorDeleteFailsAfterCommit_Partial(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey(), deleteErr: map[string]error{"AKIAOLD": errors.New("AccessDenied")}}
	stored, err := f.run(commitExec(f), nil)
	var partial *PartialRotationError
	require.ErrorAs(t, err, &partial)
	assert.Equal(t, []string{"AKIAOLD"}, partial.Leftover)
	require.Len(t, stored, 1)
	assert.Equal(t, stored[0], partial.Value, "the partial error carries the value that was committed")
	assert.Equal(t, []string{"create", "commit", "delete:AKIAOLD"}, f.calls)
}

// At the cap with an Inactive key: the Inactive key is the ONLY delete before the commit;
// the Active prior is deleted after it.
func TestAWSIAMCommit_AtCap_InactiveEvictedThenCommitThenActiveDeleted(t *testing.T) {
	f := &commitFakeIAM{keys: []iamtypes.AccessKeyMetadata{
		evictKey("AKIAACTIVE", iamtypes.StatusTypeActive),
		evictKey("AKIAINACT", iamtypes.StatusTypeInactive),
	}}
	_, err := f.run(commitExec(f), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"delete:AKIAINACT", "create", "commit", "delete:AKIAACTIVE"}, f.calls)
}

// At the cap with both keys Active: refuse, nothing created, committed or deleted.
func TestAWSIAMCommit_AtCap_BothActive_RefusedUntouched(t *testing.T) {
	f := &commitFakeIAM{keys: []iamtypes.AccessKeyMetadata{
		evictKey("AKIAA", iamtypes.StatusTypeActive),
		evictKey("AKIAB", iamtypes.StatusTypeActive),
	}}
	stored, err := f.run(commitExec(f), nil)
	require.Error(t, err)
	assert.Empty(t, stored)
	assert.Empty(t, f.calls)
}

// At the cap, commit failure: the Inactive key was already evicted (unchanged, the one
// unavoidable window), the Active prior is kept, only the new key is rolled back.
func TestAWSIAMCommit_AtCap_CommitFailure_ActivePriorKept(t *testing.T) {
	f := &commitFakeIAM{keys: []iamtypes.AccessKeyMetadata{
		evictKey("AKIAACTIVE", iamtypes.StatusTypeActive),
		evictKey("AKIAINACT", iamtypes.StatusTypeInactive),
	}}
	_, err := f.run(commitExec(f), errors.New("store down"))
	require.Error(t, err)
	assert.Equal(t, []string{"delete:AKIAINACT", "create", "commit", "delete:AKIANEW"}, f.calls)
	assert.NotContains(t, f.calls, "delete:AKIAACTIVE")
}

// The allow-list still fails closed on the commit path.
func TestAWSIAMCommit_AllowListFailsClosed(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey()}
	e := NewAWSIAMExecutor("aws-commit", "us-east-1", nil)
	e.newClient = func(context.Context) (iamAPI, error) { return f, nil }
	_, err := f.run(e, nil)
	require.Error(t, err)
	assert.Empty(t, f.calls)
}

// A nil commit callback is refused before any upstream call.
func TestAWSIAMCommit_NilCallbackRefused(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey()}
	err := commitExec(f).GenerateUpstreamCommit(context.Background(), "svc-app", nil)
	require.Error(t, err)
	assert.Empty(t, f.calls)
}

// The Manager's contained wrapper keeps GenerateUpstreamCommit for aws-iam (core would
// otherwise silently fall back to delete-before-store) and recovers a panic in the commit
// callback.
func TestAWSIAMCommit_ContainedWrapperKeepsCommitCapability(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey()}
	m := NewManager([]Executor{commitExec(f)})
	ex, ok := m.Get("aws-commit")
	require.True(t, ok)
	cg, ok := ex.(CommitAwareGenerator)
	require.True(t, ok, "the contained aws-iam executor must stay commit-aware")

	err := cg.GenerateUpstreamCommit(context.Background(), "svc-app", func(string) error { panic("boom") })
	require.Error(t, err, "a panic in the callback comes back as an error, not a crash")
}
