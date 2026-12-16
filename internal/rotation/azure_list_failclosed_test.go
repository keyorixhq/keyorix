package rotation

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// azureStubTransport answers the three Graph calls the executor makes from fixed bodies
// and records which were issued.
type azureStubTransport struct {
	mu       sync.Mutex
	listBody string
	calls    []string
}

func (s *azureStubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, status := "", 204
	switch {
	case strings.HasSuffix(req.URL.Path, "/addPassword"):
		s.calls = append(s.calls, "add")
		body, status = `{"secretText":"fresh-secret","keyId":"22222222-0000-4000-8000-000000000002"}`, 200
	case strings.HasSuffix(req.URL.Path, "/removePassword"):
		s.calls = append(s.calls, "remove")
	default:
		s.calls = append(s.calls, "list")
		body, status = s.listBody, 200
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func azureStubExecutor(listBody string) (*AzureAppSecretExecutor, *azureStubTransport) {
	st := &azureStubTransport{listBody: listBody}
	e := NewAzureAppSecretExecutor("azure", []string{"00000000-"})
	e.newClient = func(context.Context) (azureGraphAPI, error) {
		return &azureGraphClient{tokenSource: hostileTokenSource{}, http: &http.Client{Transport: st}}, nil
	}
	return e, st
}

// TestAzureGenerateUpstream_ListWithoutPasswordCredentialsFailsClosed: Graph returns
// passwordCredentials (an array, [] when the app has none) for $select=passwordCredentials,
// so a 200 list reply that omits it (or sends null / a non-array) is not an answer about
// the app's secrets. Rotating on it would add a secret and remove none of the old ones.
// The rotation must fail before addPassword, so nothing is minted or reported as rotated.
func TestAzureGenerateUpstream_ListWithoutPasswordCredentialsFailsClosed(t *testing.T) {
	for name, list := range map[string]string{
		"absent":      `{"@odata.context":"x"}`,
		"empty-obj":   `{}`,
		"null":        `{"passwordCredentials":null}`,
		"wrong-type":  `{"passwordCredentials":"oops"}`,
		"wrong-field": `{"keyCredentials":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			e, st := azureStubExecutor(list)
			got, err := e.GenerateUpstream(context.Background(), "00000000-0000-4000-8000-0000000000a1")
			if err == nil || got != "" {
				t.Fatalf("rotation reported success (%q, %v) on a list reply without a passwordCredentials array", got, err)
			}
			for _, c := range st.calls {
				if c != "list" {
					t.Fatalf("calls %v: nothing but the list may be issued before a valid list", st.calls)
				}
			}
		})
	}
}

// TestAzureGenerateUpstream_EmptyPasswordCredentialsStillRotates: an application that truly
// has no secrets ([]) is a valid answer and rotates (add, no removes).
func TestAzureGenerateUpstream_EmptyPasswordCredentialsStillRotates(t *testing.T) {
	e, st := azureStubExecutor(`{"passwordCredentials":[]}`)
	got, err := e.GenerateUpstream(context.Background(), "00000000-0000-4000-8000-0000000000a1")
	if err != nil || got != "fresh-secret" {
		t.Fatalf("got (%q, %v), want the new secret", got, err)
	}
	if strings.Join(st.calls, ",") != "list,add" {
		t.Fatalf("calls %v, want list,add", st.calls)
	}
}
