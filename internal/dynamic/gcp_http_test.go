//go:build !nogcp

package dynamic

import (
	"bytes"
	"compress/gzip"
	"context"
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
	iamcredentials "google.golang.org/api/iamcredentials/v1"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
)

// The GCP dynamic backend built its IAM Credentials client with iamcredentials.NewService(ctx),
// the SDK default HTTP client: no timeout, redirects followed with the credentialed request, an
// inflated reply read without a limit (the sibling of issue #5821 in internal/rotation). These
// tests drive the engine's own client path (Issue -> newRealGCPMinter ->
// connect.GoogleAPIHTTPClient over connect.HardenedTransport) against an in-process
// generateAccessToken endpoint with a fixed token source.

const (
	gcpDynTestSA     = "dyn@proj.iam.gserviceaccount.com"
	gcpDynTestCaller = "tok-gcp-dyn-caller"
	gcpDynTestConfig = `{"service_account":"` + gcpDynTestSA + `"}`
)

// gcpFakeIAMCredentials answers generateAccessToken with a minted token, or with reply when set.
type gcpFakeIAMCredentials struct {
	mu       sync.Mutex
	requests []string // "METHOD path"
	auth     []string // Authorization header of every request
	agents   []string // User-Agent of every request

	reply func(w http.ResponseWriter)
}

func (f *gcpFakeIAMCredentials) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.agents = append(f.agents, r.Header.Get("User-Agent"))
	f.mu.Unlock()

	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, ":generateAccessToken") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if f.reply != nil {
		f.reply(w)
		return
	}
	_, _ = w.Write([]byte(`{"accessToken":"ya29.minted-dyn","expireTime":"2031-01-02T03:04:05Z"}`))
}

func (f *gcpFakeIAMCredentials) snapshot() (requests, auth, agents []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...), append([]string(nil), f.auth...), append([]string(nil), f.agents...)
}

func gcpDynTestEngine(url string) *GCPEngine {
	return &GCPEngine{test: gcpTestEndpoint{
		endpoint:    url + "/",
		tokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: gcpDynTestCaller, TokenType: "Bearer"}),
	}}
}

// gcpDynOversized writes a token reply whose accessToken is n bytes long.
func gcpDynOversized(n int) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"accessToken":"`))
		_, _ = w.Write(bytes.Repeat([]byte("a"), n))
		_, _ = w.Write([]byte(`","expireTime":"2031-01-02T03:04:05Z"}`))
	}
}

// gcpDynGzipBomb returns a gzip body that inflates to a token reply whose accessToken is
// `inflated` bytes long: a few hundred KiB on the wire.
func gcpDynGzipBomb(t *testing.T, inflated int) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	_, err := gz.Write([]byte(`{"accessToken":"`))
	require.NoError(t, err)
	for written := 0; written < inflated; written += len(chunk) {
		_, err = gz.Write(chunk)
		require.NoError(t, err)
	}
	_, err = gz.Write([]byte(`"}`))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// gcpDynRedirect answers with a redirect to an endpoint that counts its hits.
func gcpDynRedirect(t *testing.T) (reply func(w http.ResponseWriter), hits func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accessToken":"ya29.from-redirect-target","expireTime":"2031-01-02T03:04:05Z"}`))
	}))
	t.Cleanup(other.Close)
	reply = func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL+"/v1/steal:generateAccessToken")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}
	return reply, func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// A normal Issue works through the hardened client, and the request carries the caller's
// Google credentials: option.WithHTTPClient on its own would have dropped them.
func TestGCPEngine_HardenedClient_IssueWorksAndCredentialsAttach(t *testing.T) {
	fake := &gcpFakeIAMCredentials{}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	cred, _, err := gcpDynTestEngine(srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, "ya29.minted-dyn", cred.Fields["access_token"])

	reqs, auth, agents := fake.snapshot()
	require.Len(t, reqs, 1, "one generateAccessToken call: %v", reqs)
	assert.Equal(t, "POST /v1/projects/-/serviceAccounts/"+gcpDynTestSA+":generateAccessToken", reqs[0])
	assert.Equal(t, "Bearer "+gcpDynTestCaller, auth[0], "the request lost the caller's credentials")
	assert.Contains(t, agents[0], "google-api-go-client", "the request lost the SDK parameter layer")
}

// A redirect from the IAM Credentials endpoint is not followed: the credentialed request (and
// the minted token in the reply) must not be bounced elsewhere.
func TestGCPEngine_HardenedClient_RefusesRedirects(t *testing.T) {
	reply, hits := gcpDynRedirect(t)
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: reply})
	defer srv.Close()

	_, _, err := gcpDynTestEngine(srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.Error(t, err)
	assert.Zero(t, hits(), "the redirect target must never be contacted")
}

// A token reply larger than the cap fails the Issue.
func TestGCPEngine_HardenedClient_OversizedBodyFails(t *testing.T) {
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: gcpDynOversized(3 << 20)})
	defer srv.Close()

	_, _, err := gcpDynTestEngine(srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "generate access token")
}

// A gzip bomb (small on the wire, huge inflated) is refused with a bounded read: the process
// allocates a few MiB, not the inflated size.
func TestGCPEngine_HardenedClient_GzipBombFailsWithBoundedRead(t *testing.T) {
	const inflated = 128 << 20
	bomb := gcpDynGzipBomb(t, inflated)
	require.Less(t, len(bomb), 1<<20, "the bomb must be small on the wire")
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(bomb)
	}})
	defer srv.Close()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, err := gcpDynTestEngine(srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	runtime.ReadMemStats(&after)

	require.Error(t, err)
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(inflated/2), "read must stop near the cap, not near the inflated size (allocated %d bytes)", allocated)
}

// A peer that never answers cannot hold the Issue past the client timeout.
func TestGCPEngine_HardenedClient_TimesOutOnSilentPeer(t *testing.T) {
	old := gcpHTTPTimeout
	gcpHTTPTimeout = 200 * time.Millisecond
	defer func() { gcpHTTPTimeout = old }()

	release := make(chan struct{})
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: func(http.ResponseWriter) { <-release }})
	defer srv.Close()
	defer close(release)

	start := time.Now()
	_, _, err := gcpDynTestEngine(srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
}

// Negative control: the client the backend used before (iamcredentials.NewService with the SDK
// default HTTP client; only the endpoint and the token source swapped in) accepts the oversized
// and the inflated reply and has no client timeout, so the tests above fail for the reason they
// claim (the hardened client), not because the fake server or the decoder refuses anyway.
//
// There is no redirect leg: from cloud.google.com/go/auth v0.24.6 ("Disable redirection by
// default for created http clients") the SDK default client refuses redirects itself (it answers
// "got HTTP response code 307"), so a redirect no longer separates the default client from the
// hardened one. TestGCPEngine_HardenedClient_RefusesRedirects still pins the engine's own
// behaviour; it simply has no control any more. The two legs kept here were verified against
// auth v0.24.8 / api v0.319.0 (default client Timeout 0, whole body read) and v0.24.5.
func TestGCPEngine_SDKDefaultClient_ReadsWithoutLimitAndHasNoTimeout(t *testing.T) {
	// The SDK default client is built by htransport.NewClient, the constructor NewService calls.
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: gcpDynTestCaller, TokenType: "Bearer"})
	sdkClient, _, err := htransport.NewClient(context.Background(), option.WithTokenSource(ts))
	require.NoError(t, err)
	assert.Zero(t, sdkClient.Timeout, "the SDK default client has no timeout")

	defaultEngine := func(url string) *GCPEngine {
		svc, err := iamcredentials.NewService(context.Background(),
			option.WithEndpoint(url+"/"),
			option.WithTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: gcpDynTestCaller, TokenType: "Bearer"})))
		require.NoError(t, err)
		return &GCPEngine{minter: &realGCPMinter{svc: svc}}
	}

	big := httptest.NewServer(&gcpFakeIAMCredentials{reply: gcpDynOversized(3 << 20)})
	defer big.Close()
	cred, _, err := defaultEngine(big.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.NoError(t, err, "the SDK default client reads a body over the cap")
	assert.Len(t, cred.Fields["access_token"], 3<<20)

	bomb := gcpDynGzipBomb(t, 24<<20)
	gz := httptest.NewServer(&gcpFakeIAMCredentials{reply: func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(bomb)
	}})
	defer gz.Close()
	cred, _, err = defaultEngine(gz.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.NoError(t, err, "the SDK default client inflates the whole bomb")
	assert.GreaterOrEqual(t, len(cred.Fields["access_token"]), 24<<20)
}
