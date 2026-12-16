//go:build !lean && !noaws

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

// evictFakeIAM records the ORDER of every mutating call so a test can assert what was
// touched before CreateAccessKey. Key ids are placeholders, never real credentials.
type evictFakeIAM struct {
	keys      []iamtypes.AccessKeyMetadata
	createErr error
	calls     []string // "delete:<id>" / "create"
}

func (f *evictFakeIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: f.keys}, nil
}

func (f *evictFakeIAM) CreateAccessKey(context.Context, *iam.CreateAccessKeyInput, ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error) {
	f.calls = append(f.calls, "create")
	if f.createErr != nil {
		return nil, f.createErr
	}
	return &iam.CreateAccessKeyOutput{AccessKey: &iamtypes.AccessKey{
		AccessKeyId: aws.String("AKIANEW"), SecretAccessKey: aws.String("placeholder-secret"),
	}}, nil
}

func (f *evictFakeIAM) DeleteAccessKey(_ context.Context, in *iam.DeleteAccessKeyInput, _ ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error) {
	f.calls = append(f.calls, "delete:"+aws.ToString(in.AccessKeyId))
	return &iam.DeleteAccessKeyOutput{}, nil
}

func evictKey(id string, st iamtypes.StatusType) iamtypes.AccessKeyMetadata {
	return iamtypes.AccessKeyMetadata{AccessKeyId: aws.String(id), Status: st}
}

func evictExec(f *evictFakeIAM) *AWSIAMExecutor {
	e := NewAWSIAMExecutor("aws-evict", "us-east-1", []string{"svc-"})
	e.newClient = func(context.Context) (iamAPI, error) { return f, nil }
	return e
}

// INV-ROTATION-awsiam-at-cap-evicts-inactive-only (a): at the cap with one Inactive key
// that key is deleted FIRST, the create succeeds, and the Active key is only deleted
// after the create (it is the prior being rotated out).
func TestAWSIAMAtCap_InactiveEvictedFirstActiveUntouchedUntilCreate(t *testing.T) {
	f := &evictFakeIAM{keys: []iamtypes.AccessKeyMetadata{
		evictKey("AKIAACTIVE", iamtypes.StatusTypeActive),
		evictKey("AKIAINACT", iamtypes.StatusTypeInactive),
	}}
	_, err := evictExec(f).GenerateUpstream(context.Background(), "svc-app")
	require.NoError(t, err)
	assert.Equal(t, []string{"delete:AKIAINACT", "create", "delete:AKIAACTIVE"}, f.calls)
}

// (b): both Active at the cap → nothing deleted, nothing created, an operator-actionable error.
func TestAWSIAMAtCap_BothActiveRefusesWithoutAnyMutation(t *testing.T) {
	f := &evictFakeIAM{keys: []iamtypes.AccessKeyMetadata{
		evictKey("AKIAA", iamtypes.StatusTypeActive),
		evictKey("AKIAB", iamtypes.StatusTypeActive),
	}}
	v, err := evictExec(f).GenerateUpstream(context.Background(), "svc-app")
	require.Error(t, err)
	assert.Empty(t, v)
	assert.Empty(t, f.calls, "no DeleteAccessKey and no CreateAccessKey when both keys are Active")
	assert.Contains(t, err.Error(), "both are Active")
	assert.Contains(t, err.Error(), "deactivate or delete")
	assert.NotContains(t, err.Error(), "placeholder-secret")
}

// (c): Inactive evicted, then CreateAccessKey fails → only the Inactive key is gone.
func TestAWSIAMAtCap_CreateFailureLeavesActiveKeyIntact(t *testing.T) {
	f := &evictFakeIAM{
		keys: []iamtypes.AccessKeyMetadata{
			evictKey("AKIAACTIVE", iamtypes.StatusTypeActive),
			evictKey("AKIAINACT", iamtypes.StatusTypeInactive),
		},
		createErr: errors.New("ServiceFailure"),
	}
	_, err := evictExec(f).GenerateUpstream(context.Background(), "svc-app")
	require.Error(t, err)
	assert.Equal(t, []string{"delete:AKIAINACT", "create"}, f.calls, "the Active key is never deleted")
}

// An unset/unknown Status is not proof the key is unused: it is not evicted.
func TestAWSIAMAtCap_UnknownStatusIsNotEvictable(t *testing.T) {
	f := &evictFakeIAM{keys: []iamtypes.AccessKeyMetadata{
		evictKey("AKIAX", ""), evictKey("AKIAY", ""),
	}}
	_, err := evictExec(f).GenerateUpstream(context.Background(), "svc-app")
	require.Error(t, err)
	assert.Empty(t, f.calls)
}

// (d): below the cap nothing changes: create first, then delete the prior.
func TestAWSIAMBelowCap_CreateThenDeletePriorUnchanged(t *testing.T) {
	f := &evictFakeIAM{keys: []iamtypes.AccessKeyMetadata{evictKey("AKIAONE", iamtypes.StatusTypeActive)}}
	_, err := evictExec(f).GenerateUpstream(context.Background(), "svc-app")
	require.NoError(t, err)
	assert.Equal(t, []string{"create", "delete:AKIAONE"}, f.calls)
}
