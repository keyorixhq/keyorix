package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// hangingKeyStore is a CSRFKeyStore whose read blocks: until its context ends
// when honorCtx is set, otherwise until release is closed. After release the
// read returns ring (an encoded key ring) when set, an error otherwise.
type hangingKeyStore struct {
	calls    atomic.Int32
	honorCtx bool
	release  chan struct{}
	ring     atomic.Pointer[string]
}

func (s *hangingKeyStore) GetSystemMetadata(ctx context.Context, _ string) (string, bool, error) {
	s.calls.Add(1)
	if s.honorCtx {
		<-ctx.Done()
		return "", false, ctx.Err()
	}
	<-s.release
	if r := s.ring.Load(); r != nil {
		return *r, true, nil
	}
	return "", false, errors.New("storage hung")
}

func (*hangingKeyStore) CompareAndSetSystemMetadata(context.Context, string, string, bool, string) (bool, error) {
	return false, errors.New("not used")
}

// sessionRequests sends n concurrent requests carrying a session cookie through
// h and returns their recorders once every one has returned; a request still
// blocked after 30 s fails the test (a hang detector, not a speed check).
func sessionRequests(t *testing.T, h http.Handler, method string, n int) []*httptest.ResponseRecorder {
	t.Helper()
	out := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range n {
		out[i] = httptest.NewRecorder()
		wg.Go(func() {
			req := httptest.NewRequest(method, "/api/v1/secrets", nil)
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"})
			req.Header.Set(CSRFHeaderName, "anything")
			h.ServeHTTP(out[i], req)
		})
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("requests still blocked on the CSRF key ring load after 30s")
	}
	return out
}

// TestCSRFProtection_HungRingLoadIsSharedNotQueued (SUPERFAN-1231 observation
// 1, from #6270): with the ring not loaded and the storage read hanging, every
// response to a request carrying a session cookie needs the ring. Requests
// arriving together must share ONE bounded load, not queue behind a lock and
// each start its own (three requests used to cost three loads, 10 s each, one
// after another), and none of them gets a token or passes the check.
func TestCSRFProtection_HungRingLoadIsSharedNotQueued(t *testing.T) {
	t.Parallel()
	st := &hangingKeyStore{honorCtx: true}
	p := NewCSRFProtection(st, false)
	called := false
	h := p.IssueCookie(p.Require(nextOK(&called)))

	const n = 3
	for i, rr := range sessionRequests(t, h, http.MethodPost, n) {
		assert.Equal(t, http.StatusForbidden, rr.Code, "request %d: no ring, no pass (fail closed)", i+1)
		assert.Empty(t, csrfCookiesIn(rr), "request %d: no ring, no token", i+1)
	}
	assert.False(t, called)
	assert.EqualValues(t, 1, st.calls.Load(), "%d requests arriving together share one load of the ring", n)
	assert.Nil(t, p.ring.Load())
}
