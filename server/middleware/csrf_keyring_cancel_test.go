package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gatedKeyStore is a CSRFKeyStore whose first read blocks until gate is
// closed, ignoring its context (a storage driver that does not honour
// cancellation), then behaves as the in-memory store. entered is closed when
// the first read has started.
type gatedKeyStore struct {
	*memKeyStore
	gate    chan struct{}
	entered chan struct{}
	calls   atomic.Int32
}

func newGatedKeyStore() *gatedKeyStore {
	return &gatedKeyStore{memKeyStore: newMemKeyStore(), gate: make(chan struct{}), entered: make(chan struct{})}
}

func (s *gatedKeyStore) GetSystemMetadata(ctx context.Context, key string) (string, bool, error) {
	if s.calls.Add(1) == 1 {
		close(s.entered)
		<-s.gate
	}
	return s.memKeyStore.GetSystemMetadata(ctx, key)
}

// TestCSRFProtection_CancelledWaiterDoesNotPoisonSharedLoad: with the single
// flight load of the key ring in progress, a waiter whose request context is
// cancelled returns at once (refused, fail closed) instead of waiting for the
// load; the load it abandoned still completes for the others, its result is
// not discarded or marked failed, and the next request after the load succeeds
// with no second read of storage.
func TestCSRFProtection_CancelledWaiterDoesNotPoisonSharedLoad(t *testing.T) {
	t.Parallel()
	st := newGatedKeyStore()
	p := NewCSRFProtection(st, false)
	called := false
	h := p.Require(nextOK(&called))

	post := func(ctx context.Context, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets", nil).WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"}) // nosemgrep: go.lang.security.audit.net.cookie-missing-httponly.cookie-missing-httponly, go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure -- request cookie in a test; HttpOnly/Secure are Set-Cookie attributes
		req.Header.Set(CSRFHeaderName, token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// The waiter that will be cancelled starts the load and blocks on it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelled := make(chan *httptest.ResponseRecorder, 1)
	go func() { cancelled <- post(ctx, "anything") }()
	select {
	case <-st.entered:
	case <-time.After(30 * time.Second): // hang detector
		t.Fatal("the ring load never started")
	}

	// A second waiter joins the same load and stays on it.
	other := make(chan *httptest.ResponseRecorder, 1)
	go func() { other <- post(context.Background(), "anything") }()

	cancel()
	select {
	case rr := <-cancelled:
		assert.Equal(t, http.StatusForbidden, rr.Code, "a cancelled waiter is refused (fail closed)")
	case <-time.After(5 * time.Second): // hang detector, well under the 10 s load deadline
		t.Fatal("a cancelled waiter kept waiting for the shared ring load")
	}
	assert.Nil(t, p.ring.Load(), "the load is still in flight: nothing is stored yet")
	select {
	case <-other:
		t.Fatal("the other waiter returned before the load finished")
	default:
	}

	// The load finishes: its result is stored, not poisoned by the cancelled waiter.
	close(st.gate)
	select {
	case rr := <-other:
		assert.Equal(t, http.StatusForbidden, rr.Code, "the other waiter got the ring and refuses its wrong token")
	case <-time.After(30 * time.Second): // hang detector
		t.Fatal("the remaining waiter never got the ring after the load finished")
	}
	require.NotNil(t, p.ring.Load(), "the abandoned load still stored its ring")
	assert.False(t, called)

	// The next request, with a valid token, passes with no further storage read.
	rr := post(context.Background(), p.ring.Load().Token("sess"))
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.True(t, called)
	assert.EqualValues(t, 1, st.calls.Load(), "one load served the cancelled waiter, the other waiter and the next request")
}
