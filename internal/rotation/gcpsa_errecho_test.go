//go:build !nogcp

package rotation

// gcpsa_errecho_test.go: the key names in an IAM reply are server-controlled. The executor
// names a key in its errors so an operator can remove it, but must not echo reply text: a
// name is shown only as our own service-account name plus a letters-and-digits key id.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const errEchoCanary = "kx-test-canary-7f3a9c1e"

// echoFakeGCP answers every call from its fields. The first listing returns first, later ones
// return after.
type echoFakeGCP struct {
	first, after []gcpServiceAccountKeyInfo
	newName      string
	newJSON      string
	createErr    error
	deleteErr    error
	lists        int
}

func (f *echoFakeGCP) ListKeys(context.Context, string) ([]gcpServiceAccountKeyInfo, error) {
	f.lists++
	if f.lists == 1 {
		return f.first, nil
	}
	return f.after, nil
}

func (f *echoFakeGCP) CreateKey(context.Context, string) (string, string, error) {
	return f.newName, f.newJSON, f.createErr
}

func (f *echoFakeGCP) DeleteKey(context.Context, string) error { return f.deleteErr }

func (f *echoFakeGCP) generate(commit func(string) error) error {
	e := NewGCPServiceAccountKeyExecutor("gcp-echo", []string{"rot@"})
	e.newClient = func(context.Context) (gcpKeyAPI, error) { return f, nil }
	return containExecutor(e).(CommitAwareGenerator).GenerateUpstreamCommit(context.Background(), orphanGCPRef, commit)
}

func TestGCPSAErrorsNeverEchoReplyKeyNames(t *testing.T) {
	// Names a hostile endpoint can send. None may reach an error text, whatever its shape.
	hostile := []string{
		errEchoCanary,
		"keys/" + errEchoCanary,
		"projects/p/serviceAccounts/x/keys/" + errEchoCanary,
		"projects/" + errEchoCanary + "/serviceAccounts/x/keys/abc123",
		"projects/p/serviceAccounts/" + errEchoCanary + "/keys/abc123",
		"keys/abc123\n" + errEchoCanary,
		"keys/abc123 " + errEchoCanary,
	}
	okCommit := func(string) error { return nil }
	for _, name := range hostile {
		t.Run(name, func(t *testing.T) {
			cases := map[string]error{
				// the create reply names a key but carries no key material
				"reply names key, no material": (&echoFakeGCP{newName: name}).generate(okCommit),
				// the reply is lost; the second listing shows one new key, then two
				"listing shows one new key": (&echoFakeGCP{
					after: []gcpServiceAccountKeyInfo{{Name: name}}, createErr: errReplyLost}).generate(okCommit),
				"listing shows two new keys": (&echoFakeGCP{
					after:     []gcpServiceAccountKeyInfo{{Name: name}, {Name: name + "2"}},
					createErr: errReplyLost}).generate(okCommit),
				// the commit fails and the rollback delete is refused
				"rollback refused": (&echoFakeGCP{newName: name, newJSON: `{"k":"v"}`, deleteErr: errors.New("denied")}).
					generate(func(string) error { return errStoreDown }),
				// a prior key cannot be deleted
				"prior delete refused": (&echoFakeGCP{first: []gcpServiceAccountKeyInfo{{Name: name}},
					newName: "keys/new1", newJSON: `{"k":"v"}`, deleteErr: errors.New("denied")}).generate(okCommit),
			}
			for what, err := range cases {
				require.Error(t, err, what)
				assert.NotContains(t, err.Error(), errEchoCanary, what)
				assert.NotContains(t, err.Error(), "\n", what)
			}
		})
	}
}

// A well-formed name is still reported, so the operator can find the key.
func TestGCPSAErrorsNameWellFormedKeys(t *testing.T) {
	good := "projects/real-proj/serviceAccounts/other@real-proj.iam.gserviceaccount.com/keys/0123456789abcdef0123456789abcdef01234567"
	err := (&echoFakeGCP{newName: good}).generate(func(string) error { return nil })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "projects/-/serviceAccounts/"+orphanGCPRef+"/keys/0123456789abcdef0123456789abcdef01234567")
	assert.NotContains(t, err.Error(), "not a recognised", "a well-formed name is not replaced by the placeholder")
}

// echoIAMServer is a fake IAM endpoint for the real client: it answers the listing and the
// create from its fields and drops the connection on every DELETE, so the SDK returns a
// transport error whose request URL holds the key name the reply supplied.
type echoIAMServer struct {
	keys    string // JSON array of the listed keys
	newName string
}

func (s *echoIAMServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		_, _ = fmt.Fprintf(w, `{"keys":%s}`, s.keys)
	case http.MethodPost:
		_, _ = fmt.Fprintf(w, `{"name":%q,"privateKeyData":%q}`, s.newName, base64.StdEncoding.EncodeToString([]byte(`{"k":"v"}`)))
	case http.MethodDelete:
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
}

// Over the real IAM client a failed DELETE is a *url.Error carrying the request URL, which is
// built from the reply's key name. The name must not reach the error text that way either.
func TestGCPSAErrorsNeverEchoReplyKeyNames_RealClientTransport(t *testing.T) {
	name := "projects/" + errEchoCanary + "/serviceAccounts/x/keys/abc123"
	var full []string
	for i := range gcpServiceAccountMaxKeys - 1 {
		full = append(full, fmt.Sprintf(`{"name":"keys/k%02d"}`, i))
	}
	full = append(full, fmt.Sprintf(`{"name":%q,"disabled":true}`, name))
	okCommit := func(string) error { return nil }
	for what, tc := range map[string]struct {
		srv    echoIAMServer
		commit func(string) error
	}{
		"prior delete": {srv: echoIAMServer{keys: fmt.Sprintf(`[{"name":%q}]`, name), newName: "keys/new1"}, commit: okCommit},
		"rollback":     {srv: echoIAMServer{keys: `[]`, newName: name}, commit: func(string) error { return errStoreDown }},
		"eviction":     {srv: echoIAMServer{keys: "[" + strings.Join(full, ",") + "]", newName: "keys/new1"}, commit: okCommit},
	} {
		t.Run(what, func(t *testing.T) {
			srv := httptest.NewServer(&tc.srv)
			defer srv.Close()
			e := NewGCPServiceAccountKeyExecutor("gcp-echo", []string{"rot@"})
			e.newClient = func(ctx context.Context) (gcpKeyAPI, error) {
				svc, err := newGCPIAMService(ctx, http.DefaultTransport, gcpTestEndpoint{endpoint: srv.URL, noAuth: true})
				if err != nil {
					return nil, err
				}
				return &gcpIAMClient{svc: svc}, nil
			}
			err := e.GenerateUpstreamCommit(context.Background(), orphanGCPRef, tc.commit)
			require.Error(t, err)
			var ue *url.Error
			require.ErrorAs(t, err, &ue, "the transport error is still wrapped")
			assert.NotContains(t, err.Error(), errEchoCanary)
			if what == "rollback" {
				assert.ErrorIs(t, err, errStoreDown, "the commit error is still wrapped")
			}
		})
	}
}
