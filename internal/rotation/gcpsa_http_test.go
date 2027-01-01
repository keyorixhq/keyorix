//go:build !nogcp

package rotation

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	iam "google.golang.org/api/iam/v1"
	"google.golang.org/api/option"

	"github.com/keyorixhq/keyorix/internal/connect"
)

// Issue #5821: the gcp-service-account executor built its IAM client with iam.NewService(ctx),
// i.e. the SDK default HTTP client: no timeout, redirects followed, an inflated response body
// read without a limit. These tests drive the executor's own client path (GenerateUpstream ->
// client() -> newGCPIAMService) against an in-process IAM endpoint with a fixed token source.

const (
	gcpTestRef   = "rot@proj.iam.gserviceaccount.com"
	gcpTestToken = "tok-gcp-5821"
)

// gcpFakeIAM is a minimal IAM keys API: list returns one prior key, create returns a key file,
// delete returns {}. listBody, when set, replaces the list response body.
type gcpFakeIAM struct {
	mu       sync.Mutex
	requests []string // "METHOD path"
	auth     []string // Authorization header of every request
	agents   []string // User-Agent of every request

	listBody func(w http.ResponseWriter)
}

func (f *gcpFakeIAM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.agents = append(f.agents, r.Header.Get("User-Agent"))
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/keys"):
		if f.listBody != nil {
			f.listBody(w)
			return
		}
		_, _ = w.Write([]byte(`{"keys":[{"name":"projects/proj/serviceAccounts/` + gcpTestRef + `/keys/old1","validAfterTime":"2026-01-01T00:00:00Z"}]}`))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/keys"):
		keyFile := base64.StdEncoding.EncodeToString([]byte(`{"type":"service_account","private_key_id":"new1"}`))
		_, _ = w.Write([]byte(`{"name":"projects/proj/serviceAccounts/` + gcpTestRef + `/keys/new1","privateKeyData":"` + keyFile + `"}`))
	case r.Method == http.MethodDelete:
		_, _ = w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

func (f *gcpFakeIAM) snapshot() (requests, auth, agents []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...), append([]string(nil), f.auth...), append([]string(nil), f.agents...)
}

// mutations are the requests that change the account's keys.
func (f *gcpFakeIAM) mutations() []string {
	reqs, _, _ := f.snapshot()
	var out []string
	for _, r := range reqs {
		if !strings.HasPrefix(r, "GET ") {
			out = append(out, r)
		}
	}
	return out
}

func newGCPTestExecutor(url string) *GCPServiceAccountKeyExecutor {
	e := NewGCPServiceAccountKeyExecutor("gcp-test", []string{"rot@"})
	e.test = gcpTestEndpoint{
		endpoint:    url + "/",
		tokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: gcpTestToken, TokenType: "Bearer"}),
	}
	return e
}

// gzipBomb returns a gzip body that inflates to a JSON key list whose one key name is
// `inflated` bytes long: a few hundred KiB on the wire.
func gzipBomb(t *testing.T, inflated int) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	_, err := gz.Write([]byte(`{"keys":[{"name":"`))
	require.NoError(t, err)
	for written := 0; written < inflated; written += len(chunk) {
		_, err = gz.Write(chunk)
		require.NoError(t, err)
	}
	_, err = gz.Write([]byte(`"}]}`))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// A normal create/delete/list rotation works through the hardened client, and every request
// carries the Google credentials: option.WithHTTPClient on its own would have dropped them.
func TestGCPServiceAccount_HardenedClient_RotationWorksAndCredentialsAttach(t *testing.T) {
	fake := &gcpFakeIAM{}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	got, err := newGCPTestExecutor(srv.URL).GenerateUpstream(context.Background(), gcpTestRef)
	require.NoError(t, err)
	assert.Contains(t, got, `"private_key_id":"new1"`)

	reqs, auth, agents := fake.snapshot()
	require.Len(t, reqs, 3, "list, create, delete of the prior key: %v", reqs)
	assert.True(t, strings.HasPrefix(reqs[0], "GET ") && strings.HasSuffix(reqs[0], "/keys"), reqs[0])
	assert.True(t, strings.HasPrefix(reqs[1], "POST ") && strings.HasSuffix(reqs[1], "/keys"), reqs[1])
	assert.True(t, strings.HasPrefix(reqs[2], "DELETE ") && strings.HasSuffix(reqs[2], "/keys/old1"), reqs[2])
	for i, a := range auth {
		assert.Equal(t, "Bearer "+gcpTestToken, a, "request %d (%s) lost its credentials", i, reqs[i])
		assert.Contains(t, agents[i], "google-api-go-client", "request %d lost the SDK parameter layer", i)
	}
}

// A list response larger than the cap fails the rotation before any key is created or deleted.
func TestGCPServiceAccount_HardenedClient_OversizedBodyFailsBeforeAnyMutation(t *testing.T) {
	fake := &gcpFakeIAM{listBody: func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"keys":[{"name":"`))
		_, _ = w.Write(bytes.Repeat([]byte("a"), 3<<20))
		_, _ = w.Write([]byte(`"}]}`))
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	_, err := newGCPTestExecutor(srv.URL).GenerateUpstream(context.Background(), gcpTestRef)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "list keys")
	assert.Empty(t, fake.mutations(), "nothing may be created or deleted after an unreadable key list")
}

// A gzip bomb (small on the wire, huge inflated) is refused with a bounded read: the process
// allocates a few MiB, not the inflated size.
func TestGCPServiceAccount_HardenedClient_GzipBombFailsWithBoundedRead(t *testing.T) {
	const inflated = 128 << 20
	bomb := gzipBomb(t, inflated)
	require.Less(t, len(bomb), 1<<20, "the bomb must be small on the wire")
	fake := &gcpFakeIAM{listBody: func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(bomb)
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := newGCPTestExecutor(srv.URL).GenerateUpstream(context.Background(), gcpTestRef)
	runtime.ReadMemStats(&after)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "list keys")
	assert.Empty(t, fake.mutations())
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(inflated/2), "read must stop near the cap, not near the inflated size (allocated %d bytes)", allocated)
}

// Negative control: with the SDK-default-like base transport the same bomb is inflated and
// accepted, so the two tests above fail for the reason they claim (the cap), not because the
// fake server or the decoder rejects the body anyway.
func TestGCPServiceAccount_UnhardenedBaseTransport_InflatesBombWithoutLimit(t *testing.T) {
	bomb := gzipBomb(t, 24<<20)
	fake := &gcpFakeIAM{listBody: func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(bomb)
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	test := newGCPTestExecutor(srv.URL).test
	svc, err := newGCPIAMService(context.Background(), http.DefaultTransport, test)
	require.NoError(t, err)
	keys, err := (&gcpIAMClient{svc: svc}).ListKeys(context.Background(), "projects/-/serviceAccounts/"+gcpTestRef)
	require.NoError(t, err, "an unhardened client reads the whole inflated body")
	require.Len(t, keys, 1)
	assert.Greater(t, len(keys[0].Name), 24<<20-1)

	// the same for the plain oversized body of the test above
	big := &gcpFakeIAM{listBody: func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"keys":[{"name":"`))
		_, _ = w.Write(bytes.Repeat([]byte("a"), 3<<20))
		_, _ = w.Write([]byte(`"}]}`))
	}}
	bigSrv := httptest.NewServer(big)
	defer bigSrv.Close()
	svc, err = newGCPIAMService(context.Background(), http.DefaultTransport, newGCPTestExecutor(bigSrv.URL).test)
	require.NoError(t, err)
	keys, err = (&gcpIAMClient{svc: svc}).ListKeys(context.Background(), "projects/-/serviceAccounts/"+gcpTestRef)
	require.NoError(t, err, "an unhardened client reads a body over the cap")
	require.Len(t, keys, 1)
}

// A redirect from IAM is not followed: the credentialed request must not be bounced elsewhere.
func TestGCPServiceAccount_HardenedClient_RefusesRedirects(t *testing.T) {
	var hits int
	var mu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer other.Close()
	fake := &gcpFakeIAM{listBody: func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL+"/v1/steal")
		w.WriteHeader(http.StatusFound)
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	_, err := newGCPTestExecutor(srv.URL).GenerateUpstream(context.Background(), gcpTestRef)
	require.Error(t, err)
	mu.Lock()
	defer mu.Unlock()
	assert.Zero(t, hits, "the redirect target must never be contacted")
	assert.Empty(t, fake.mutations())
}

// A peer that never answers cannot hold the rotation past the client timeout.
func TestGCPServiceAccount_HardenedClient_TimesOutOnSilentPeer(t *testing.T) {
	old := gcpHTTPTimeout
	gcpHTTPTimeout = 200 * time.Millisecond
	defer func() { gcpHTTPTimeout = old }()

	release := make(chan struct{})
	fake := &gcpFakeIAM{listBody: func(http.ResponseWriter) { <-release }}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	defer close(release)

	start := time.Now()
	_, err := newGCPTestExecutor(srv.URL).GenerateUpstream(context.Background(), gcpTestRef)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Empty(t, fake.mutations())
}

// unhardenedGCPIAMClient builds the IAM client exactly like newGCPIAMService (through
// connect.GoogleAPIHTTPClient, so credentials and the SDK parameter layer are identical) and then
// removes one guard from the resulting *http.Client via mutate. It is the guard-removed control
// for the redirect and timeout tests: the same harness with the guard off must behave badly.
func unhardenedGCPIAMClient(t *testing.T, url string, mutate func(*http.Client)) *gcpIAMClient {
	t.Helper()
	ctx := context.Background()
	test := newGCPTestExecutor(url).test
	hc, err := connect.GoogleAPIHTTPClient(ctx, http.DefaultTransport, gcpHTTPTimeout,
		option.WithScopes(iam.CloudPlatformScope), option.WithTokenSource(test.tokenSource))
	require.NoError(t, err)
	mutate(hc)
	svc, err := iam.NewService(ctx, option.WithEndpoint(test.endpoint), option.WithHTTPClient(hc))
	require.NoError(t, err)
	return &gcpIAMClient{svc: svc}
}

// Negative control for RefusesRedirects: with CheckRedirect removed the credentialed list request
// IS bounced to the other server, so the refusal above is the redirect guard and not something
// else (a fake server that errors, a decoder that rejects a 302) making the call fail.
func TestGCPServiceAccount_UnhardenedClient_FollowsRedirects(t *testing.T) {
	var hits int
	var mu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer other.Close()
	fake := &gcpFakeIAM{listBody: func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL+"/v1/steal")
		w.WriteHeader(http.StatusFound)
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	c := unhardenedGCPIAMClient(t, srv.URL, func(hc *http.Client) { hc.CheckRedirect = nil })
	keys, err := c.ListKeys(context.Background(), "projects/-/serviceAccounts/"+gcpTestRef)
	require.NoError(t, err, "an unhardened client follows the redirect and reads the other server's reply")
	assert.Empty(t, keys)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, hits, "the redirect target must have been contacted")
}

// Negative control for TimesOutOnSilentPeer: with Timeout 0 the same silent peer holds the call
// well past the 200 ms the hardened client is cut off at, so that test measures the client
// timeout and not, say, the server giving up.
func TestGCPServiceAccount_UnhardenedClient_DoesNotTimeOutOnSilentPeer(t *testing.T) {
	old := gcpHTTPTimeout
	gcpHTTPTimeout = 200 * time.Millisecond
	defer func() { gcpHTTPTimeout = old }()

	release := make(chan struct{})
	fake := &gcpFakeIAM{listBody: func(http.ResponseWriter) { <-release }}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	c := unhardenedGCPIAMClient(t, srv.URL, func(hc *http.Client) { hc.Timeout = 0 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.ListKeys(ctx, "projects/-/serviceAccounts/"+gcpTestRef)
		done <- err
	}()

	select {
	case err := <-done:
		close(release)
		t.Fatalf("an unhardened client must still be waiting on a silent peer after 5x the hardened timeout, but returned: %v", err)
	case <-time.After(time.Second):
	}
	close(release)
	cancel()
	<-done
}
