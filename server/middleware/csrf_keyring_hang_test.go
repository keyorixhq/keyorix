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

	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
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
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"}) // nosemgrep: go.lang.security.audit.net.cookie-missing-httponly.cookie-missing-httponly, go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure -- request cookie in a test; HttpOnly/Secure are Set-Cookie attributes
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
	// A short shared deadline keeps the run fast; the pause after it keeps
	// calls == 1 even if a request arrives after the deadline.
	p.loadTimeout = 500 * time.Millisecond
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

// A request cancelled while it waits for the shared load stops waiting at once
// and fails closed: it gets no ring, though the load (default 10 s deadline,
// storage ignoring its context) is still in flight.
func TestCSRFProtection_CancelledWaiterFailsClosedWithoutWaitingForTheLoad(t *testing.T) {
	t.Parallel()
	st := &hangingKeyStore{release: make(chan struct{})}
	p := NewCSRFProtection(st, false)
	t.Cleanup(func() { close(st.release) })

	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan *csrfguard.Keyring, 1)
	go func() { got <- p.keyring(ctx) }()
	cancel()
	select {
	case ring := <-got:
		assert.Nil(t, ring, "a cancelled waiter gets no ring")
	case <-time.After(5 * time.Second): // hang detector, well under the 10 s load deadline
		t.Fatal("a cancelled request kept waiting for the ring load")
	}
	assert.Nil(t, p.ring.Load())
}
