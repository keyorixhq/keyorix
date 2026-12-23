package keyorix

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// FuzzFetchValueGoneOnlyOnServerReason is the hostile-server oracle for the "gone"
// classification: the server answers any 4xx/5xx status (429 excluded: it is waited out
// and retried) with any body. Oracles:
//
//  1. No panic.
//  2. errors.Is(err, ErrSecretGone) implies the status was 404 AND the body carries
//     the server's "secret_not_found" reason (or a JSON \u escape that could spell it).
//     In particular a 403 is never gone, whatever its body.
//  3. A 403 is never ErrUnauthorized.
//
// Oracle 2 is a necessary condition computed from the raw bytes, independent of the
// client's JSON parsing; it does not verify that every reasoned 404 is gone (that is
// TestClient_404IsGoneOnlyWithServerReason).
func FuzzFetchValueGoneOnlyOnServerReason(f *testing.F) {
	f.Add(uint16(http.StatusForbidden), []byte(""))
	f.Add(uint16(http.StatusForbidden), []byte("<html>403 Forbidden</html>"))
	f.Add(uint16(http.StatusForbidden), []byte(`{"error":"NotFound","details":{"reason":"secret_not_found"}}`))
	f.Add(uint16(http.StatusForbidden), []byte(`{"error":"Forbidden"}`))
	f.Add(uint16(http.StatusForbidden), []byte(`{"error":"SecretAccessOutsideSchedule"}`))
	f.Add(uint16(http.StatusNotFound), []byte(`{"details":{"reason":"secret_not_found"}}`))
	f.Add(uint16(http.StatusNotFound), []byte(`{"error":"NotFound"}`))
	f.Add(uint16(http.StatusUnauthorized), []byte(`{"details":{"reason":"secret_not_found"}}`))
	f.Add(uint16(http.StatusConflict), []byte(`{"error":"SecretSuspended","details":{"clear_synced_copies":true}}`))

	var (
		mu     sync.Mutex
		status int
		body   []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		s, b := status, body
		mu.Unlock()
		w.WriteHeader(s)
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")

	f.Fuzz(func(t *testing.T, code uint16, raw []byte) {
		s := 400 + int(code)%200
		if s == http.StatusTooManyRequests {
			s = http.StatusForbidden
		}
		mu.Lock()
		status, body = s, raw
		mu.Unlock()

		_, err := c.FetchValue(context.Background(), "app/production/db")
		if err == nil {
			t.Fatalf("HTTP %d answered with success", s)
		}
		mayCarryReason := bytes.Contains(raw, []byte("secret_not_found")) || bytes.Contains(raw, []byte(`\u`))
		if errors.Is(err, ErrSecretGone) && (s != http.StatusNotFound || !mayCarryReason) {
			t.Fatalf("HTTP %d classified as gone without the server's 404 reason: %v", s, err)
		}
		if s == http.StatusForbidden && errors.Is(err, ErrUnauthorized) {
			t.Fatalf("HTTP 403 classified as unauthorized: %v", err)
		}
	})
}
