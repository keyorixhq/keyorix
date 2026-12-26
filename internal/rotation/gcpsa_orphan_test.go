//go:build !nogcp

package rotation

// gcpsa_orphan_test.go: issue #5919, item 2. GCP creates the key but the create reply never
// arrives whole. A key carries no client-chosen marker, so the executor must NOT delete
// anything: it lists the keys again and names the key(s) new since the first listing in the
// error, so the operator can remove the one this attempt created. What it does NOT verify:
// IAM's own listing lag (a just-created key missing from the second listing gives the
// "no new key" text, modelled here only by a fake that lists nothing new).

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/googleapi"
)

const orphanGCPRef = "rot@proj.iam.gserviceaccount.com"

// orphanGCPKeyBase is how an error names a key: our own service-account name plus the key id
// from the reply (gcpKeyNameForError), not the reply's own name text.
const orphanGCPKeyBase = "projects/-/serviceAccounts/" + orphanGCPRef + "/keys/"

// orphanFakeGCP creates the key in its store and then fails the reply with createErr
// (returning replyName, if set, as a reply that named the key but whose data was unreadable).
type orphanFakeGCP struct {
	keys      []gcpServiceAccountKeyInfo
	createErr error
	replyName bool
	onCreate  func(*orphanFakeGCP)
	listErr   error // the second listing fails
	creates   int
	lists     int
	calls     []string
}

func (f *orphanFakeGCP) ListKeys(ctx context.Context, _ string) ([]gcpServiceAccountKeyInfo, error) {
	if err := ctx.Err(); err != nil {
		f.calls = append(f.calls, "list-refused-ctx-done")
		return nil, err
	}
	f.lists++
	f.calls = append(f.calls, "list")
	if f.lists > 1 && f.listErr != nil {
		return nil, f.listErr
	}
	return slices.Clone(f.keys), nil
}

func (f *orphanFakeGCP) CreateKey(context.Context, string) (string, string, error) {
	f.calls = append(f.calls, "create")
	if ge := (*googleapi.Error)(nil); errors.As(f.createErr, &ge) && ge.Code < 500 {
		return "", "", f.createErr // refused: nothing created
	}
	f.creates++
	name := fmt.Sprintf("keys/new%d", f.creates)
	f.keys = append(f.keys, gcpServiceAccountKeyInfo{Name: name})
	if f.onCreate != nil {
		f.onCreate(f)
	}
	if f.replyName {
		return name, "", f.createErr
	}
	return "", "", f.createErr
}

func (f *orphanFakeGCP) DeleteKey(_ context.Context, name string) error {
	f.calls = append(f.calls, "delete:"+name)
	return nil
}

func (f *orphanFakeGCP) run(ctx context.Context, t *testing.T) ([]string, error) {
	t.Helper()
	e := NewGCPServiceAccountKeyExecutor("gcp-orphan", []string{"rot@"})
	e.newClient = func(context.Context) (gcpKeyAPI, error) { return f, nil }
	var stored []string
	err := containExecutor(e).(CommitAwareGenerator).GenerateUpstreamCommit(ctx, orphanGCPRef, func(v string) error {
		stored = append(stored, v)
		return nil
	})
	return stored, err
}

func (f *orphanFakeGCP) assertNothingDeleted(t *testing.T) {
	t.Helper()
	for _, c := range f.calls {
		assert.False(t, strings.HasPrefix(c, "delete:"), "a key was deleted after an unreadable create reply: %v", f.calls)
	}
}

func assertGCPOrphanErr(t *testing.T, err error, stored []string) {
	t.Helper()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "private_key")
	assert.Empty(t, stored, "nothing may be committed after an unreadable create reply")
}

var errReplyLost = errors.New("unexpected EOF")

// The red test of #5919 for GCP: the create reply is lost, the error names the new key, and
// nothing is deleted (neither the new key nor a prior).
func TestGCPSAUnreadableCreateReply_NamesNewKeyDeletesNothing(t *testing.T) {
	f := &orphanFakeGCP{keys: gcpPriors("keys/old1", "keys/old2"), createErr: errReplyLost}
	stored, err := f.run(context.Background(), t)
	assertGCPOrphanErr(t, err, stored)
	require.ErrorIs(t, err, errReplyLost)
	assert.Contains(t, err.Error(), "may be live and unrecorded: "+orphanGCPKeyBase+"new1")
	assert.NotContains(t, err.Error(), "keys/old")
	f.assertNothingDeleted(t)
	assert.Equal(t, []string{"list", "create", "list"}, f.calls)
}

// A concurrent rotation (or an operator) creates a key at the same time: both new keys are
// named as candidates and neither is deleted.
func TestGCPSAUnreadableCreateReply_ConcurrentKey_NamesCandidates(t *testing.T) {
	f := &orphanFakeGCP{keys: gcpPriors("keys/old1"), createErr: errReplyLost, onCreate: func(f *orphanFakeGCP) {
		f.keys = append(f.keys, gcpServiceAccountKeyInfo{Name: "keys/peer"})
	}}
	stored, err := f.run(context.Background(), t)
	assertGCPOrphanErr(t, err, stored)
	assert.Contains(t, err.Error(), "["+orphanGCPKeyBase+"new1 "+orphanGCPKeyBase+"peer]")
	f.assertNothingDeleted(t)
}

// The second listing fails: the error says a new key may be live, nothing is deleted.
func TestGCPSAUnreadableCreateReply_ListFails(t *testing.T) {
	listErr := errors.New("googleapi: Error 503: backend unavailable")
	f := &orphanFakeGCP{keys: gcpPriors("keys/old1"), createErr: errReplyLost, listErr: listErr}
	stored, err := f.run(context.Background(), t)
	assertGCPOrphanErr(t, err, stored)
	require.ErrorIs(t, err, errReplyLost)
	require.ErrorIs(t, err, listErr)
	assert.Contains(t, err.Error(), "live and unrecorded")
	f.assertNothingDeleted(t)
}

// The caller's context is cancelled while the create is in flight: the second listing runs on a
// context that survives it, and the key is still named.
func TestGCPSAUnreadableCreateReply_CallerCancelled_StillNames(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &orphanFakeGCP{keys: gcpPriors("keys/old1"), createErr: context.Canceled, onCreate: func(*orphanFakeGCP) { cancel() }}
	stored, err := f.run(ctx, t)
	assertGCPOrphanErr(t, err, stored)
	assert.Contains(t, err.Error(), "keys/new1")
	assert.Equal(t, []string{"list", "create", "list"}, f.calls)
	f.assertNothingDeleted(t)
}

// The reply named the key but its key data was unreadable: the key is named without a second listing.
func TestGCPSAUnreadableCreateReply_ReplyNamedKey(t *testing.T) {
	f := &orphanFakeGCP{keys: gcpPriors("keys/old1"), createErr: errors.New("decode private key data: illegal base64"), replyName: true}
	stored, err := f.run(context.Background(), t)
	assertGCPOrphanErr(t, err, stored)
	assert.Contains(t, err.Error(), "keys/new1")
	assert.Equal(t, []string{"list", "create"}, f.calls)
	f.assertNothingDeleted(t)
}

// A 4xx is IAM refusing the create: no key exists, no second listing runs, nothing is deleted.
func TestGCPSACreateRefused_NoSecondList(t *testing.T) {
	f := &orphanFakeGCP{keys: gcpPriors("keys/old1"), createErr: &googleapi.Error{Code: 400, Message: "FAILED_PRECONDITION"}}
	stored, err := f.run(context.Background(), t)
	assertGCPOrphanErr(t, err, stored)
	assert.Equal(t, []string{"list", "create"}, f.calls)
	f.assertNothingDeleted(t)
}

// gcpOrphanIAM is a stateful IAM endpoint for the real client: create adds a key and then
// answers createStatus (no body), so the real client sees a googleapi.Error of that code.
type gcpOrphanIAM struct {
	mu           sync.Mutex
	keys         []string
	createStatus int
	log          []string
}

func (s *gcpOrphanIAM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		s.log = append(s.log, "list")
		var parts []string
		for _, k := range s.keys {
			parts = append(parts, fmt.Sprintf(`{"name":%q}`, k))
		}
		_, _ = fmt.Fprintf(w, `{"keys":[%s]}`, strings.Join(parts, ","))
	case http.MethodPost:
		s.log = append(s.log, "create")
		if s.createStatus >= 400 && s.createStatus < 500 {
			w.WriteHeader(s.createStatus)
			_, _ = w.Write([]byte(`{"error":{"code":400}}`))
			return
		}
		name := gcpHostileKeyBase + "new1"
		s.keys = append(s.keys, name)
		if s.createStatus != 0 {
			w.WriteHeader(s.createStatus)
			return
		}
		_, _ = fmt.Fprintf(w, `{"name":%q,"privateKeyData":%q}`, name, base64.StdEncoding.EncodeToString([]byte(`{"type":"service_account"}`)))
	default:
		s.log = append(s.log, r.Method)
		_, _ = w.Write([]byte(`{}`))
	}
}

// Over the real IAM client: a 4xx create is a refusal (no second listing), a 5xx after the key
// was created is not (second listing, the key is named, nothing deleted).
func TestGCPSAUnreadableCreateReply_RealClientStatusClassification(t *testing.T) {
	for _, tc := range []struct {
		status   int
		wantLog  []string
		wantName bool
	}{
		{status: http.StatusBadRequest, wantLog: []string{"list", "create"}},
		{status: http.StatusBadGateway, wantLog: []string{"list", "create", "list"}, wantName: true},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			s := &gcpOrphanIAM{keys: []string{gcpHostileKeyBase + "k00"}, createStatus: tc.status}
			srv := httptest.NewServer(s)
			defer srv.Close()
			e := NewGCPServiceAccountKeyExecutor("gcp-orphan", []string{"rot@"})
			e.newClient = func(ctx context.Context) (gcpKeyAPI, error) {
				svc, err := newGCPIAMService(ctx, http.DefaultTransport, gcpTestEndpoint{endpoint: srv.URL, noAuth: true})
				if err != nil {
					return nil, err
				}
				return &gcpIAMClient{svc: svc}, nil
			}
			var stored []string
			err := e.GenerateUpstreamCommit(context.Background(), orphanGCPRef, func(v string) error {
				stored = append(stored, v)
				return nil
			})
			assertGCPOrphanErr(t, err, stored)
			assert.Equal(t, tc.wantLog, s.log)
			if tc.wantName {
				assert.Contains(t, err.Error(), orphanGCPKeyBase+"new1")
			}
		})
	}
}
