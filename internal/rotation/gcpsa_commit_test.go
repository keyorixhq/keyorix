//go:build !nogcp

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

// commitFakeGCP is a stateful IAM key store: create adds a key, delete removes one, so a
// second rotation sees what the first left behind. Every call and every commit goes into ONE
// ordered log ("create" / "commit" / "delete:<name>"), the input of commitOrderViolation (#5617).
type commitFakeGCP struct {
	keys        []gcpServiceAccountKeyInfo
	createErr   error              // create refused, nothing created
	replyLost   bool               // key created upstream, reply unreadable
	noName      bool               // reply carries key material but no key name
	deleteErr   map[string]error   // per key name
	cancelAfter context.CancelFunc // called once the create succeeded
	n           int
	calls       []string
}

const gcpCommitKeyFile = `{"type":"service_account","private_key_id":"%s"}`

func (f *commitFakeGCP) ListKeys(context.Context, string) ([]gcpServiceAccountKeyInfo, error) {
	return slices.Clone(f.keys), nil
}

func (f *commitFakeGCP) CreateKey(context.Context, string) (string, string, error) {
	f.calls = append(f.calls, "create")
	if f.createErr != nil {
		return "", "", f.createErr
	}
	f.n++
	name := fmt.Sprintf("keys/new%d", f.n)
	f.keys = append(f.keys, gcpServiceAccountKeyInfo{Name: name})
	if f.cancelAfter != nil {
		f.cancelAfter()
	}
	if f.replyLost {
		return "", "", errors.New("unexpected EOF reading the create reply")
	}
	if f.noName {
		name = ""
	}
	return name, fmt.Sprintf(gcpCommitKeyFile, fmt.Sprintf("new%d", f.n)), nil
}

// DeleteKey refuses a done context, as the real client does.
func (f *commitFakeGCP) DeleteKey(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		f.calls = append(f.calls, "delete-refused-ctx-done:"+name)
		return err
	}
	f.calls = append(f.calls, "delete:"+name)
	if err := f.deleteErr[name]; err != nil {
		return err
	}
	f.keys = slices.DeleteFunc(f.keys, func(k gcpServiceAccountKeyInfo) bool { return k.Name == name })
	return nil
}

func (f *commitFakeGCP) names() []string {
	out := make([]string, 0, len(f.keys))
	for _, k := range f.keys {
		out = append(out, k.Name)
	}
	return out
}

func (f *commitFakeGCP) disabled() map[string]bool {
	m := map[string]bool{}
	for _, k := range f.keys {
		if k.Disabled {
			m[k.Name] = true
		}
	}
	return m
}

func gcpCommitExec(f *commitFakeGCP) *GCPServiceAccountKeyExecutor {
	e := NewGCPServiceAccountKeyExecutor("gcp-commit", []string{"rot@"})
	e.newClient = func(context.Context) (gcpKeyAPI, error) { return f, nil }
	return e
}

const gcpCommitRef = "rot@proj.iam.gserviceaccount.com"

// run drives GenerateUpstreamCommit through the Manager's containment wrapper, as core does.
func (f *commitFakeGCP) run(ctx context.Context, t *testing.T, commit func(string) error) (stored []string, err error) {
	t.Helper()
	cg, ok := containExecutor(gcpCommitExec(f)).(CommitAwareGenerator)
	require.True(t, ok, "the contained gcp-service-account executor must be commit-aware")
	err = cg.GenerateUpstreamCommit(ctx, gcpCommitRef, func(v string) error {
		f.calls = append(f.calls, "commit")
		stored = append(stored, v)
		if commit != nil {
			return commit(v)
		}
		return nil
	})
	return stored, err
}

func gcpPriors(names ...string) []gcpServiceAccountKeyInfo {
	out := make([]gcpServiceAccountKeyInfo, 0, len(names))
	for _, n := range names {
		out = append(out, gcpServiceAccountKeyInfo{Name: n})
	}
	return out
}

func gcpAtCap(disabledIdx int) []gcpServiceAccountKeyInfo {
	keys := make([]gcpServiceAccountKeyInfo, gcpServiceAccountMaxKeys)
	for i := range keys {
		keys[i] = gcpServiceAccountKeyInfo{Name: fmt.Sprintf("keys/k%02d", i), Disabled: i == disabledIdx}
	}
	return keys
}

// assertNoKeyMaterial: no error text may carry the key file the create returned.
func assertNoKeyMaterial(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		assert.NotContains(t, err.Error(), "private_key_id")
		assert.NotContains(t, err.Error(), "service_account")
	}
}

// Two priors below the cap: create, commit, then delete both priors; only the new key remains.
func TestGCPSACommit_TwoPriors_CreateCommitThenDeleteBoth(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1", "keys/old2")}
	stored, err := f.run(context.Background(), t, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:keys/old1", "delete:keys/old2"}, f.calls)
	assert.Equal(t, []string{"keys/new1"}, f.names())
	require.Len(t, stored, 1)
	assert.Equal(t, fmt.Sprintf(gcpCommitKeyFile, "new1"), stored[0])
}

// Commit fails: only the new key is deleted, both priors stay, the commit error is reachable.
func TestGCPSACommit_CommitFails_DeletesOnlyNewKey(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1", "keys/old2")}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Contains(t, err.Error(), "prior keys were kept")
	assertNoKeyMaterial(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:keys/new1"}, f.calls)
	assert.Equal(t, []string{"keys/old1", "keys/old2"}, f.names())
}

// Commit fails and the rollback delete fails too: the error names the orphaned key (resource
// name, not key material), still wraps the commit error, and no prior was touched.
func TestGCPSACommit_CommitFails_RollbackFails_NamesOrphan(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1"), deleteErr: map[string]error{"keys/new1": errors.New("PERMISSION_DENIED")}}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Contains(t, err.Error(), "keys/new1")
	assert.Contains(t, err.Error(), "could not be removed")
	assertNoKeyMaterial(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:keys/new1"}, f.calls)
	assert.Contains(t, f.names(), "keys/old1")
}

// A prior delete fails after a good commit: the partial error names the leftover and carries
// the value that was already committed; the other prior is still deleted.
func TestGCPSACommit_PriorDeleteFailsAfterCommit_Partial(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1", "keys/old2"), deleteErr: map[string]error{"keys/old2": errors.New("PERMISSION_DENIED")}}
	stored, err := f.run(context.Background(), t, nil)
	var partial *PartialRotationError
	require.ErrorAs(t, err, &partial)
	assert.Equal(t, []string{"keys/old2"}, partial.Leftover)
	require.Len(t, stored, 1)
	assert.Equal(t, stored[0], partial.Value)
	assert.Equal(t, []string{"create", "commit", "delete:keys/old1", "delete:keys/old2"}, f.calls)
}

// The key is created upstream but the reply is lost: nothing is committed and nothing deleted;
// the priors stay (the orphaned key is a documented gap, its name never reached us).
func TestGCPSACommit_CreateReplyLost_NoCommitNoDelete(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1", "keys/old2"), replyLost: true}
	stored, err := f.run(context.Background(), t, nil)
	require.Error(t, err)
	assert.Empty(t, stored)
	assert.Equal(t, []string{"create"}, f.calls)
	assert.Subset(t, f.names(), []string{"keys/old1", "keys/old2"})
}

// Create refused: no commit, no delete.
func TestGCPSACommit_CreateRefused_NoCommitNoDelete(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1"), createErr: errors.New("FAILED_PRECONDITION")}
	stored, err := f.run(context.Background(), t, nil)
	require.Error(t, err)
	assert.Empty(t, stored)
	assert.Equal(t, []string{"create"}, f.calls)
}

// A crash between the commit and the prior deletes (modelled as a panic right after the store,
// contained by the Manager wrapper): the value is stored, the priors are still live, nothing is
// lost. The next rotation lists the leftover keys as priors and removes them after its commit.
func TestGCPSACommit_CrashBetweenCommitAndDelete_NextRotationConverges(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1", "keys/old2")}
	stored, err := f.run(context.Background(), t, func(string) error { panic("process dies after the store") })
	require.Error(t, err, "the contained panic comes back as an error")
	require.Len(t, stored, 1, "the new key was committed before the crash")
	assert.Equal(t, []string{"create", "commit"}, f.calls, "no delete ran after the crash")
	assert.Equal(t, []string{"keys/old1", "keys/old2", "keys/new1"}, f.names())

	f.calls = nil
	_, err = f.run(context.Background(), t, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"create", "commit", "delete:keys/old1", "delete:keys/old2", "delete:keys/new1"}, f.calls)
	assert.Equal(t, []string{"keys/new2"}, f.names())
}

// The caller's context is cancelled after the create and the store fails on it: the rollback
// still reaches the backend on its own context, so the new key is not orphaned.
func TestGCPSACommit_CtxCancelledAfterCreate_RollbackStillRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &commitFakeGCP{keys: gcpPriors("keys/old1"), cancelAfter: cancel}
	_, err := f.run(ctx, t, func(string) error { return ctx.Err() })
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, []string{"create", "commit", "delete:keys/new1"}, f.calls)
	assert.Equal(t, []string{"keys/old1"}, f.names())
}

// The caller's context is cancelled after the create but the store still succeeds: the value is
// kept, the prior deletes are refused by the done context, and the result is a partial error
// naming the leftover prior (never a silent success, never a lost value).
func TestGCPSACommit_CtxCancelledAfterCreate_CommitOK_Partial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &commitFakeGCP{keys: gcpPriors("keys/old1"), cancelAfter: cancel}
	stored, err := f.run(ctx, t, nil)
	var partial *PartialRotationError
	require.ErrorAs(t, err, &partial)
	assert.Equal(t, []string{"keys/old1"}, partial.Leftover)
	require.Len(t, stored, 1)
	assert.Equal(t, stored[0], partial.Value)
	assert.Equal(t, []string{"create", "commit", "delete-refused-ctx-done:keys/old1"}, f.calls)
}

// At the cap with one Disabled key: that key is the only delete before the commit (unchanged,
// #5641); a failed commit then rolls back only the new key and keeps every enabled prior.
func TestGCPSACommit_AtCap_DisabledEvicted_CommitFails_EnabledKept(t *testing.T) {
	f := &commitFakeGCP{keys: gcpAtCap(4)}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Equal(t, []string{"delete:keys/k04", "create", "commit", "delete:keys/new1"}, f.calls)
	assert.Len(t, f.names(), gcpServiceAccountMaxKeys-1)
}

// At the cap with every key enabled: refused, nothing created, committed or deleted.
func TestGCPSACommit_AtCap_AllEnabled_Refused(t *testing.T) {
	f := &commitFakeGCP{keys: gcpAtCap(-1)}
	stored, err := f.run(context.Background(), t, nil)
	require.Error(t, err)
	assert.Empty(t, stored)
	assert.Empty(t, f.calls)
}

// A create reply with key material but no key name: a failed commit cannot roll the key back,
// says so, and deletes nothing (in particular never DeleteKey("")).
func TestGCPSACommit_NoKeyName_CommitFails_SaysSoDeletesNothing(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1"), noName: true}
	_, err := f.run(context.Background(), t, func(string) error { return errStoreDown })
	require.ErrorIs(t, err, errStoreDown)
	assert.Contains(t, err.Error(), "no key name")
	assertNoKeyMaterial(t, err)
	assert.Equal(t, []string{"create", "commit"}, f.calls)
}

// A nil commit callback is refused before any upstream call.
func TestGCPSACommit_NilCallbackRefused(t *testing.T) {
	f := &commitFakeGCP{keys: gcpPriors("keys/old1")}
	require.Error(t, gcpCommitExec(f).GenerateUpstreamCommit(context.Background(), gcpCommitRef, nil))
	assert.Empty(t, f.calls)
}

// INV-ROTATION-commit-before-delete over every scenario above: no delete before a successful
// commit except the at-cap Disabled eviction before the create, and after a failed commit only
// the new key.
func TestGCPSACommitOrder_NoDeleteBeforeCommit(t *testing.T) {
	cases := []struct {
		name      string
		f         *commitFakeGCP
		commitErr error
	}{
		{name: "no priors", f: &commitFakeGCP{}},
		{name: "two priors", f: &commitFakeGCP{keys: gcpPriors("keys/a", "keys/b")}},
		{name: "two priors, commit fails", f: &commitFakeGCP{keys: gcpPriors("keys/a", "keys/b")}, commitErr: errStoreDown},
		{name: "commit fails, rollback fails", f: &commitFakeGCP{keys: gcpPriors("keys/a"), deleteErr: map[string]error{"keys/new1": errStoreDown}}, commitErr: errStoreDown},
		{name: "prior delete fails", f: &commitFakeGCP{keys: gcpPriors("keys/a", "keys/b"), deleteErr: map[string]error{"keys/a": errStoreDown}}},
		{name: "reply lost", f: &commitFakeGCP{keys: gcpPriors("keys/a"), replyLost: true}},
		{name: "create refused", f: &commitFakeGCP{keys: gcpPriors("keys/a"), createErr: errStoreDown}},
		{name: "at cap, disabled", f: &commitFakeGCP{keys: gcpAtCap(3)}},
		{name: "at cap, disabled, commit fails", f: &commitFakeGCP{keys: gcpAtCap(3)}, commitErr: errStoreDown},
		{name: "at cap, all enabled", f: &commitFakeGCP{keys: gcpAtCap(-1)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			disabled := tc.f.disabled()
			_, _ = tc.f.run(context.Background(), t, func(string) error { return tc.commitErr })
			assert.Empty(t, commitOrderViolation(tc.f.calls, disabled, "keys/new1", tc.commitErr != nil), "calls: %v", tc.f.calls)
		})
	}
}
