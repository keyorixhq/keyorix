package rotation

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ctxCheckingIAM fails a DeleteAccessKey sent with a done context, as the real SDK does.
type ctxCheckingIAM struct{ *commitFakeIAM }

func (f ctxCheckingIAM) DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, opts ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		f.calls = append(f.calls, "delete-refused-ctx-done")
		return nil, err
	}
	return f.commitFakeIAM.DeleteAccessKey(ctx, in, opts...)
}

// A store that fails because the request context was cancelled (client disconnect, shutdown)
// must still roll back the key it created: otherwise that key is live, unrecorded, and takes
// the second IAM slot (REVIEW-5707-DEEP-1 L1).
func TestAWSIAMCommit_CommitFailure_RollbackSurvivesCancelledCtx(t *testing.T) {
	f := &commitFakeIAM{keys: oneActiveKey()}
	e := NewAWSIAMExecutor("aws-commit", "us-east-1", []string{"svc-"})
	e.newClient = func(context.Context) (iamAPI, error) { return ctxCheckingIAM{f}, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := e.GenerateUpstreamCommit(ctx, "svc-app", func(string) error {
		f.calls = append(f.calls, "commit")
		cancel()
		return context.Canceled
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled))
	assert.Equal(t, []string{"create", "commit", "delete:AKIANEW"}, f.calls,
		"the new key is removed despite the cancelled context; the prior key is kept")
	assert.NotContains(t, err.Error(), "could not be removed")
}
