//go:build !lean && !noaws

package rotation

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lostReplyIAM is a stateful IAM: CreateAccessKey records the new key in its store and then
// fails the call with createErr, as when the request reached AWS and the reply was lost.
type lostReplyIAM struct {
	store     []iamtypes.AccessKeyMetadata
	createErr error
	refused   bool // createErr is a refusal: nothing is stored
	listErr   error
	deleteErr map[string]error
	lists     int
	deleted   []string
}

func (f *lostReplyIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	f.lists++
	if f.listErr != nil && f.lists > 1 {
		return nil, f.listErr
	}
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: slices.Clone(f.store)}, nil
}

func (f *lostReplyIAM) CreateAccessKey(context.Context, *iam.CreateAccessKeyInput, ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error) {
	if !f.refused {
		f.store = append(f.store, evictKey("AKIALOST", iamtypes.StatusTypeActive))
	}
	return nil, f.createErr
}

func (f *lostReplyIAM) DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, _ ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := aws.ToString(in.AccessKeyId)
	f.deleted = append(f.deleted, id)
	if err := f.deleteErr[id]; err != nil {
		return nil, err
	}
	f.store = slices.DeleteFunc(f.store, func(k iamtypes.AccessKeyMetadata) bool { return aws.ToString(k.AccessKeyId) == id })
	return &iam.DeleteAccessKeyOutput{}, nil
}

func (f *lostReplyIAM) ids() []string {
	var out []string
	for _, k := range f.store {
		out = append(out, aws.ToString(k.AccessKeyId))
	}
	return out
}

func lostReplyRun(ctx context.Context, f *lostReplyIAM) (committed bool, err error) {
	e := NewAWSIAMExecutor("aws-lost", "us-east-1", []string{"svc-"})
	e.newClient = func(context.Context) (iamAPI, error) { return f, nil }
	err = e.GenerateUpstreamCommit(ctx, "svc-app", func(string) error { committed = true; return nil })
	return committed, err
}

// statusErr stands in for *awshttp.ResponseError, which iamCreateRefused reads through its
// HTTPStatusCode method.
type statusErr struct {
	status int
	code   string
}

func (e *statusErr) Error() string       { return e.code }
func (e *statusErr) HTTPStatusCode() int { return e.status }

func iamStatusErr(status int, code string) error { return &statusErr{status, code} }

// The request reached AWS, the reply was lost: the key AWS created must be removed, the prior
// key must be untouched, and nothing is committed (INV-ROTATION-lost-create-reply-reconciled).
func TestAWSIAMLostCreateReply_RemovesOnlyTheNewKey(t *testing.T) {
	for name, createErr := range map[string]error{
		"connection reset": errors.New("read: connection reset by peer"),
		"timeout":          context.DeadlineExceeded,
		"503":              iamStatusErr(503, "ServiceUnavailable"),
	} {
		t.Run(name, func(t *testing.T) {
			f := &lostReplyIAM{store: []iamtypes.AccessKeyMetadata{evictKey("AKIAOLD", iamtypes.StatusTypeActive)}, createErr: createErr}
			committed, err := lostReplyRun(context.Background(), f)
			require.Error(t, err)
			assert.ErrorIs(t, err, createErr)
			assert.False(t, committed)
			assert.Equal(t, []string{"AKIAOLD"}, f.ids(), "the key AWS created is gone, the prior key is untouched")
			assert.Equal(t, []string{"AKIALOST"}, f.deleted, "only the unrecorded key is deleted")
			assert.Contains(t, err.Error(), "AKIALOST")
		})
	}
}

// At the cap the Inactive key is evicted before the create; the lost create must still remove
// only the new key and keep the Active one.
func TestAWSIAMLostCreateReply_AtCap_KeepsActivePrior(t *testing.T) {
	f := &lostReplyIAM{
		store:     []iamtypes.AccessKeyMetadata{evictKey("AKIAACT", iamtypes.StatusTypeActive), evictKey("AKIAINACT", iamtypes.StatusTypeInactive)},
		createErr: errors.New("connection reset"),
	}
	_, err := lostReplyRun(context.Background(), f)
	require.Error(t, err)
	assert.Equal(t, []string{"AKIAACT"}, f.ids())
	assert.Equal(t, []string{"AKIAINACT", "AKIALOST"}, f.deleted)
}

// The caller cancelled (shutdown, client disconnect) while the create was in flight: the
// reconcile runs on a context that survives that.
func TestAWSIAMLostCreateReply_CallerCancelled_StillReconciles(t *testing.T) {
	f := &lostReplyIAM{store: []iamtypes.AccessKeyMetadata{evictKey("AKIAOLD", iamtypes.StatusTypeActive)}, createErr: context.Canceled}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// the list before the create sees a done ctx only in a real SDK; the fake ignores it there
	_, err := lostReplyRun(ctx, f)
	require.Error(t, err)
	assert.Equal(t, []string{"AKIAOLD"}, f.ids())
	assert.Equal(t, []string{"AKIALOST"}, f.deleted)
}

// The delete of the unrecorded key fails: the error names the key, the prior key stays.
func TestAWSIAMLostCreateReply_DeleteFails_NamesKey(t *testing.T) {
	f := &lostReplyIAM{
		store:     []iamtypes.AccessKeyMetadata{evictKey("AKIAOLD", iamtypes.StatusTypeActive)},
		createErr: errors.New("connection reset"),
		deleteErr: map[string]error{"AKIALOST": errors.New("AccessDenied")},
	}
	_, err := lostReplyRun(context.Background(), f)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "AKIALOST")
	assert.Contains(t, err.Error(), "live but unrecorded")
	assert.Contains(t, err.Error(), "connection reset")
	assert.Equal(t, []string{"AKIAOLD", "AKIALOST"}, f.ids())
}

// The re-list fails: nothing is deleted and the error says a key may be live.
func TestAWSIAMLostCreateReply_ListFails_DeletesNothing(t *testing.T) {
	f := &lostReplyIAM{
		store:     []iamtypes.AccessKeyMetadata{evictKey("AKIAOLD", iamtypes.StatusTypeActive)},
		createErr: errors.New("connection reset"),
		listErr:   errors.New("list down"),
	}
	_, err := lostReplyRun(context.Background(), f)
	require.Error(t, err)
	assert.Empty(t, f.deleted)
	assert.Contains(t, err.Error(), "live but unrecorded")
	assert.Contains(t, err.Error(), "connection reset")
}

// A 4xx (LimitExceeded, AccessDenied) is a refusal: nothing was created, so no second list and
// no delete.
func TestAWSIAMCreateRefused_NoReconcile(t *testing.T) {
	createErr := iamStatusErr(409, "LimitExceeded")
	f := &lostReplyIAM{store: []iamtypes.AccessKeyMetadata{evictKey("AKIAOLD", iamtypes.StatusTypeActive)}, createErr: createErr, refused: true}
	_, err := lostReplyRun(context.Background(), f)
	require.Error(t, err)
	assert.ErrorIs(t, err, createErr)
	assert.Equal(t, 1, f.lists, "no second listing after a refusal")
	assert.Empty(t, f.deleted)
}
