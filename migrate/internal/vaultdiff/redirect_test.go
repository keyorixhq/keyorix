package vaultdiff

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestRealRefusesRedirectWithToken checks that the FromEnv client never follows a redirect:
// every request carries X-Vault-Token, so following one would hand the token to the target.
func TestRealRefusesRedirectWithToken(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/sys/x", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	t.Setenv(EnvAddr, redir.URL) // 127.0.0.1, passes checkLoopback
	t.Setenv(EnvToken, "root-test")
	t.Setenv(EnvAllowRemote, "")
	r, ok, err := FromEnv()
	if !ok || err != nil {
		t.Fatalf("FromEnv: ok=%v err=%v", ok, err)
	}
	if err := r.do("GET", "sys/x", "root-test", nil, nil); err == nil {
		t.Fatal("redirect followed: want a status 307 error")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect target received %d request(s) carrying X-Vault-Token", n)
	}
}
