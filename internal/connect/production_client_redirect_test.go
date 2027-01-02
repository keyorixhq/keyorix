package connect

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The redirect refusal in azureKVHTTPClient (azurekv.go) and awsSMHTTPClient (awssm.go) was
// only exercised by tests that build their own client with refuseRedirect, so deleting the
// field from either production constructor left every test green. These drive the
// constructors' own clients against a redirecting peer.

func redirectPeer(t *testing.T) (srv *httptest.Server, targetHits *atomic.Int32) {
	t.Helper()
	targetHits = new(atomic.Int32)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
	}))
	t.Cleanup(target.Close)
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	return srv, targetHits
}

func TestProductionClients_RefuseRedirects(t *testing.T) {
	for name, mk := range map[string]func() *http.Client{"azurekv": azureKVHTTPClient, "awssm": awsSMHTTPClient} {
		t.Run(name, func(t *testing.T) {
			srv, hits := redirectPeer(t)
			resp, err := mk().Get(srv.URL)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode, "the 307 must surface as the response")
			assert.Zero(t, hits.Load(), "the redirect target must never be contacted")
		})
	}
}

// Negative control: the same production client with CheckRedirect removed follows the 307.
func TestProductionClients_NoCheckRedirect_FollowsRedirect(t *testing.T) {
	for name, mk := range map[string]func() *http.Client{"azurekv": azureKVHTTPClient, "awssm": awsSMHTTPClient} {
		t.Run(name, func(t *testing.T) {
			srv, hits := redirectPeer(t)
			c := mk()
			c.CheckRedirect = nil
			resp, err := c.Get(srv.URL)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, int32(1), hits.Load(), "without the guard the target is contacted")
		})
	}
}
