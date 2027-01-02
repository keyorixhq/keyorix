//go:build !nogcp

package dynamic

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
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

	"github.com/keyorixhq/keyorix/internal/connect"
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

// gcpDynRedirect answers with a redirect to an endpoint that counts its hits and records the
// Authorization header of each.
func gcpDynRedirect(t *testing.T) (reply func(w http.ResponseWriter), hits func() int, targetAuth func() []string) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	var auth []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accessToken":"ya29.from-redirect-target","expireTime":"2031-01-02T03:04:05Z"}`))
	}))
	t.Cleanup(other.Close)
	reply = func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL+"/v1/steal:generateAccessToken")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}
	return reply,
		func() int { mu.Lock(); defer mu.Unlock(); return n },
		func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), auth...) }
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
	reply, hits, _ := gcpDynRedirect(t)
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

// Controls. Each hardened-client test above passes only because one guard holds, so each guard
// gets a control: the same production client with that one guard removed, against the same
// fixture, must show the exposure. If a control stops showing it (the fixture or the decoder
// refuses anyway), the hardened-client test it backs would pass without the guard and is vacuous.
//
// The controls are the production constructors with a guard knocked out in the test, not the SDK
// default client: what that client does changes with the SDK version (the auth library's default
// client stopped following redirects), the guard set under test does not.

func gcpDynControlTokenSource() oauth2.TokenSource {
	return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: gcpDynTestCaller, TokenType: "Bearer"})
}

// gcpDynNoRedirectGuardEngine is the engine's client (connect.GoogleAPIHTTPClient over
// connect.HardenedTransport, as newRealGCPMinter builds it) with only CheckRedirect removed.
func gcpDynNoRedirectGuardEngine(t *testing.T, url string) *GCPEngine {
	t.Helper()
	ctx := context.Background()
	hc, err := connect.GoogleAPIHTTPClient(ctx, connect.HardenedTransport(), gcpHTTPTimeout,
		option.WithScopes(iamcredentials.CloudPlatformScope), option.WithTokenSource(gcpDynControlTokenSource()))
	require.NoError(t, err)
	require.NotNil(t, hc.CheckRedirect, "GoogleAPIHTTPClient no longer sets CheckRedirect: the redirect guard moved, update this control")
	hc.CheckRedirect = nil
	svc, err := iamcredentials.NewService(ctx, option.WithEndpoint(url+"/"), option.WithHTTPClient(hc))
	require.NoError(t, err)
	return &GCPEngine{minter: &realGCPMinter{svc: svc}}
}

// gcpDynNoSizeCapEngine is newRealGCPMinter itself (redirects still refused, same timeout) over a
// plain transport instead of connect.HardenedTransport: the response cap is the only guard missing.
func gcpDynNoSizeCapEngine(t *testing.T, url string) *GCPEngine {
	t.Helper()
	m, err := newRealGCPMinter(context.Background(), http.DefaultTransport.(*http.Transport).Clone(),
		gcpTestEndpoint{endpoint: url + "/", tokenSource: gcpDynControlTokenSource()})
	require.NoError(t, err)
	return &GCPEngine{minter: m}
}

// Control for TestGCPEngine_HardenedClient_RefusesRedirects: without CheckRedirect the same
// fixture is followed, the redirect target is contacted and receives the caller's bearer token.
func TestGCPEngine_Control_NoRedirectGuardFollowsRedirect(t *testing.T) {
	reply, hits, targetAuth := gcpDynRedirect(t)
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: reply})
	defer srv.Close()

	cred, _, err := gcpDynNoRedirectGuardEngine(t, srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.NoError(t, err, "without the redirect guard the client must follow the redirect")
	assert.Equal(t, "ya29.from-redirect-target", cred.Fields["access_token"])
	assert.Equal(t, 1, hits())
	assert.Equal(t, []string{"Bearer " + gcpDynTestCaller}, targetAuth(), "the credentialed request is bounced to the redirect target")
}

// Control for TestGCPEngine_HardenedClient_OversizedBodyFails: without the response cap the same
// oversized reply is accepted whole.
func TestGCPEngine_Control_NoSizeCapReadsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: gcpDynOversized(3 << 20)})
	defer srv.Close()

	cred, _, err := gcpDynNoSizeCapEngine(t, srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.NoError(t, err, "without the response cap the client must accept a body over it")
	assert.Len(t, cred.Fields["access_token"], 3<<20)
}

// Control for TestGCPEngine_HardenedClient_GzipBombFailsWithBoundedRead: without the response cap
// the whole bomb is inflated and read (a smaller bomb than the positive test, to keep the control cheap).
func TestGCPEngine_Control_NoSizeCapInflatesGzipBomb(t *testing.T) {
	bomb := gcpDynGzipBomb(t, 24<<20)
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(bomb)
	}})
	defer srv.Close()

	cred, _, err := gcpDynNoSizeCapEngine(t, srv.URL).Issue(context.Background(), gcpDynTestConfig, "", time.Hour)
	require.NoError(t, err, "without the response cap the client must inflate the whole bomb")
	assert.GreaterOrEqual(t, len(cred.Fields["access_token"]), 24<<20)
}

// Control for TestGCPEngine_HardenedClient_TimesOutOnSilentPeer: with the client timeout removed
// the same silent peer holds the Issue until the caller's own deadline.
func TestGCPEngine_Control_NoTimeoutHangsOnSilentPeer(t *testing.T) {
	old := gcpHTTPTimeout
	gcpHTTPTimeout = 0
	defer func() { gcpHTTPTimeout = old }()

	release := make(chan struct{})
	srv := httptest.NewServer(&gcpFakeIAMCredentials{reply: func(http.ResponseWriter) { <-release }})
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, err := gcpDynTestEngine(srv.URL).Issue(ctx, gcpDynTestConfig, "", time.Hour)
	require.Error(t, err)
	assert.True(t, errors.Is(err, context.DeadlineExceeded), "only the caller's deadline ends the call: %v", err)
	assert.GreaterOrEqual(t, time.Since(start), 650*time.Millisecond)
}
