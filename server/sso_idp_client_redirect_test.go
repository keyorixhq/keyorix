package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// GUARD-CONTROLS-TAILS-1 (follow-up to #6479): the production constructor
// ssoIdPHTTPClient must refuse a 3xx that leaves the IdP's origin. The existing
// tests drive the policy function (redirect_policy_test.go), the exchange through
// a provider (sso_exchange_egress_test.go) and boot-time discovery; none of them
// turns red if CheckRedirect is deleted from this constructor and the exchange
// client is built some other way. This one drives the constructor's own client.

func crossOriginRedirectPeer(t *testing.T, code int) (idp *httptest.Server, targetHits *atomic.Int32) {
	t.Helper()
	targetHits = new(atomic.Int32)
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetHits.Add(1)
	}))
	t.Cleanup(target.Close)
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", code)
	}))
	t.Cleanup(idp.Close)
	return idp, targetHits
}

func TestSSOIdPHTTPClient_RefusesCrossOriginRedirect(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			idp, hits := crossOriginRedirectPeer(t, code)
			resp, err := ssoIdPHTTPClient().Get(idp.URL)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Fatal("a cross-origin redirect from the IdP was followed")
			}
			if n := hits.Load(); n != 0 {
				t.Fatalf("the redirect target received %d request(s), want 0", n)
			}
		})
	}
}

// Control: the production client with CheckRedirect removed follows the same
// redirect, so the test above is red when the constructor drops the field.
func TestSSOIdPHTTPClient_NoCheckRedirect_FollowsRedirect(t *testing.T) {
	idp, hits := crossOriginRedirectPeer(t, http.StatusTemporaryRedirect)
	c := ssoIdPHTTPClient()
	c.CheckRedirect = nil
	resp, err := c.Get(idp.URL)
	if err != nil {
		t.Fatalf("control request failed: %v", err)
	}
	_ = resp.Body.Close()
	if n := hits.Load(); n != 1 {
		t.Fatalf("control: redirect target got %d request(s), want 1 (the guard test cannot tell the guard from its absence)", n)
	}
}
