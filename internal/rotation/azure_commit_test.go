package rotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commitFakeAzure is a stateful Graph password-credential store: add appends a secret, remove
// drops one. Every call and every commit goes into ONE ordered log ("create" / "commit" /
// "delete:<keyId>"), the input of commitOrderViolation (#5617).
type commitFakeAzure struct {
	ids         []string
	names       map[string]string  // keyId -> displayName of the secrets this fake added
	findErr     error              // the lookup by name fails
	addErr      error              // add refused (Graph's cap answers 400), nothing added
	replyLost   bool               // secret added upstream, reply unreadable
	noKeyID     bool               // reply carries secretText but no keyId
	removeErr   map[string]error   // per keyId
	cancelAfter context.CancelFunc // called once the add succeeded
	n           int
	calls       []string
}

func (f *commitFakeAzure) ListPasswordKeyIDs(context.Context, string) ([]string, error) {
	return slices.Clone(f.ids), nil
}

// FindPasswordKeyIDs refuses a done context, as the real client does.
func (f *commitFakeAzure) FindPasswordKeyIDs(ctx context.Context, _, name string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		f.calls = append(f.calls, "find-refused-ctx-done")
		return nil, err
	}
	f.calls = append(f.calls, "find")
	if f.findErr != nil {
		return nil, f.findErr
	}
	var out []string
	for _, id := range f.ids {
		if f.names[id] == name {
			out = append(out, id)
		}
	}
	return out, nil
}

func (f *commitFakeAzure) AddPassword(_ context.Context, _, name string) (string, string, error) {
	f.calls = append(f.calls, "create")
	if f.addErr != nil {
		return "", "", f.addErr
	}
	f.n++
	id := fmt.Sprintf("new%d", f.n)
	f.ids = append(f.ids, id)
	if f.names == nil {
		f.names = map[string]string{}
	}
	f.names[id] = name
	if f.cancelAfter != nil {
		f.cancelAfter()
	}
	if f.replyLost {
		return "", "", errors.New("graph POST: unexpected EOF")
	}
	if f.noKeyID {
		id = ""
	}
	return id, fmt.Sprintf("secret-text-%d", f.n), nil
}

// RemovePassword refuses a done context, as the real client does.
func (f *commitFakeAzure) RemovePassword(ctx context.Context, _, keyID string) error {
	if err := ctx.Err(); err != nil {
		f.calls = append(f.calls, "delete-refused-ctx-done:"+keyID)
		return err
	}
	f.calls = append(f.calls, "delete:"+keyID)
	if err := f.removeErr[keyID]; err != nil {
		return err
	}
	f.ids = slices.DeleteFunc(f.ids, func(s string) bool { return s == keyID })
	return nil
}

// errStoreDown is the commit (store) failure the commit tests inject.
var errStoreDown = errors.New("store down")

const azureCommitRef = "00000000-0000-4000-8000-0000000000a1"

func (f *commitFakeAzure) run(ctx context.Context, t *testing.T, commit func(string) error) (stored []string, err error) {
	t.Helper()
	e := NewAzureAppSecretExecutor("azure-commit", []string{"00000000-"})
	e.newClient = func(context.Context) (azureGraphAPI, error) { return f, nil }
	cg, ok := containExecutor(e).(CommitAwareGenerator)
	require.True(t, ok, "the contained azure-app executor must be commit-aware")
	err = cg.GenerateUpstreamCommit(ctx, azureCommitRef, func(v string) error {
		f.calls = append(f.calls, "commit")
		stored = append(stored, v)
		if commit != nil {
			return commit(v)
		}
		return nil
	})
	return stored, err
}

func assertNoSecretText(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		assert.NotContains(t, err.Error(), "secret-text-")
	}
}

func TestAzureCommit_TwoPriors_CreateCommitThenRemoveBoth(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1", "old2"}}
	stored, err := f.run(context.Background(), t, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:old1", "delete:old2"}, f.calls)
	assert.Equal(t, []string{"new1"}, f.ids)
	assert.Equal(t, []string{"secret-text-1"}, stored)
}

func TestAzureCommit_CommitFails_RemovesOnlyNewSecret(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1", "old2"}}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Contains(t, err.Error(), "prior secrets were kept")
	assertNoSecretText(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:new1"}, f.calls)
	assert.Equal(t, []string{"old1", "old2"}, f.ids)
}

func TestAzureCommit_CommitFails_RollbackFails_NamesOrphan(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1"}, removeErr: map[string]error{"new1": errors.New("graph POST returned 403")}}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Contains(t, err.Error(), "new1")
	assert.Contains(t, err.Error(), "could not be removed")
	assertNoSecretText(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:new1"}, f.calls)
	assert.Contains(t, f.ids, "old1")
}

func TestAzureCommit_PriorRemoveFailsAfterCommit_Partial(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1", "old2"}, removeErr: map[string]error{"old1": errors.New("graph POST returned 500")}}
	stored, err := f.run(context.Background(), t, nil)
	var partial *PartialRotationError
	require.ErrorAs(t, err, &partial)
	assert.Equal(t, []string{"old1"}, partial.Leftover)
	require.Len(t, stored, 1)
	assert.Equal(t, stored[0], partial.Value)
	assert.Equal(t, []string{"create", "commit", "delete:old1", "delete:old2"}, f.calls)
}

// The secret is added upstream but the reply is lost: nothing is committed, the secret named
// with this attempt's nonce is removed and the priors stay (issue #5919).
func TestAzureCommit_AddReplyLost_RemovesOnlyNewSecret(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1", "old2"}, replyLost: true}
	stored, err := f.run(context.Background(), t, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "was removed and the prior secrets were kept")
	assertNoSecretText(t, err)
	assert.Empty(t, stored)
	assert.Equal(t, []string{"create", "find", "delete:new1"}, f.calls)
	assert.Equal(t, []string{"old1", "old2"}, f.ids)
}

// Graph refuses addPassword at its cap: Azure has no eviction, so nothing is removed or committed.
func TestAzureCommit_AtCap_AddRefused_NothingRemoved(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1", "old2"}, addErr: &azureGraphStatusError{method: "POST", status: 400}}
	stored, err := f.run(context.Background(), t, nil)
	require.Error(t, err)
	assert.Empty(t, stored)
	assert.Equal(t, []string{"create"}, f.calls)
	assert.Equal(t, []string{"old1", "old2"}, f.ids)
}

func TestAzureCommit_CrashBetweenCommitAndRemove_NextRotationConverges(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1", "old2"}}
	stored, err := f.run(context.Background(), t, func(string) error { panic("process dies after the store") })
	require.Error(t, err)
	require.Len(t, stored, 1)
	assert.Equal(t, []string{"create", "commit"}, f.calls)
	assert.Equal(t, []string{"old1", "old2", "new1"}, f.ids)

	f.calls = nil
	_, err = f.run(context.Background(), t, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:old1", "delete:old2", "delete:new1"}, f.calls)
	assert.Equal(t, []string{"new2"}, f.ids)
}

func TestAzureCommit_CtxCancelledAfterCreate_RollbackStillRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &commitFakeAzure{ids: []string{"old1"}, cancelAfter: cancel}
	_, err := f.run(ctx, t, func(string) error { return ctx.Err() })
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, []string{"create", "commit", "delete:new1"}, f.calls)
	assert.Equal(t, []string{"old1"}, f.ids)
}

func TestAzureCommit_CtxCancelledAfterCreate_CommitOK_Partial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &commitFakeAzure{ids: []string{"old1"}, cancelAfter: cancel}
	stored, err := f.run(ctx, t, nil)
	var partial *PartialRotationError
	require.ErrorAs(t, err, &partial)
	assert.Equal(t, []string{"old1"}, partial.Leftover)
	require.Len(t, stored, 1)
	assert.Equal(t, []string{"create", "commit", "delete-refused-ctx-done:old1"}, f.calls)
}

func TestAzureCommit_NoKeyID_CommitFails_SaysSoRemovesNothing(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1"}, noKeyID: true}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Contains(t, err.Error(), "no keyId")
	assertNoSecretText(t, err)
	assert.Equal(t, []string{"create", "commit"}, f.calls)
}

func TestAzureCommit_NilCallbackRefused(t *testing.T) {
	f := &commitFakeAzure{ids: []string{"old1"}}
	e := NewAzureAppSecretExecutor("azure-commit", []string{"00000000-"})
	e.newClient = func(context.Context) (azureGraphAPI, error) { return f, nil }
	require.Error(t, e.GenerateUpstreamCommit(context.Background(), azureCommitRef, nil))
	assert.Empty(t, f.calls)
}

// INV-ROTATION-commit-before-delete over every scenario: Azure has no eviction, so no remove
// may run before a successful commit, and after a failed commit only the new secret.
func TestAzureCommitOrder_NoDeleteBeforeCommit(t *testing.T) {
	cases := []struct {
		name      string
		f         *commitFakeAzure
		commitErr error
	}{
		{name: "no priors", f: &commitFakeAzure{}},
		{name: "two priors", f: &commitFakeAzure{ids: []string{"a", "b"}}},
		{name: "two priors, commit fails", f: &commitFakeAzure{ids: []string{"a", "b"}}, commitErr: errStoreDown},
		{name: "commit fails, rollback fails", f: &commitFakeAzure{ids: []string{"a"}, removeErr: map[string]error{"new1": errStoreDown}}, commitErr: errStoreDown},
		{name: "prior remove fails", f: &commitFakeAzure{ids: []string{"a", "b"}, removeErr: map[string]error{"a": errStoreDown}}},
		{name: "reply lost", f: &commitFakeAzure{ids: []string{"a"}, replyLost: true}},
		{name: "at cap", f: &commitFakeAzure{ids: []string{"a"}, addErr: &azureGraphStatusError{method: "POST", status: 400}}},
		{name: "add fails without a reply", f: &commitFakeAzure{ids: []string{"a"}, addErr: errStoreDown}},
		{name: "reply lost, lookup fails", f: &commitFakeAzure{ids: []string{"a"}, replyLost: true, findErr: errStoreDown}},
		{name: "reply lost, remove fails", f: &commitFakeAzure{ids: []string{"a"}, replyLost: true, removeErr: map[string]error{"new1": errStoreDown}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = tc.f.run(context.Background(), t, func(string) error { return tc.commitErr })
			assert.Empty(t, commitOrderViolation(tc.f.calls, nil, "new1", tc.commitErr != nil), "calls: %v", tc.f.calls)
		})
	}
}
