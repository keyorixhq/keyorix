package middleware

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCSRFProtection_HungRingLoadBoundedAndRetriedAfterPause: a read that
// ignores its deadline still holds no request past it; while it hangs, and for
// the pause after it ran into its deadline, requests are refused at once
// without another read; after the pause a read that works loads the ring.
func TestCSRFProtection_HungRingLoadBoundedAndRetriedAfterPause(t *testing.T) {
	t.Parallel()
	st := &hangingKeyStore{release: make(chan struct{})}
	t.Cleanup(func() {
		select {
		case <-st.release:
		default:
			close(st.release)
		}
	})
	p := NewCSRFProtection(st, false)
	p.loadTimeout = 50 * time.Millisecond
	p.retryAfterHang = time.Hour
	called := false
	h := p.IssueCookie(p.Require(nextOK(&called)))

	for i, rr := range sessionRequests(t, h, http.MethodPost, 8) {
		assert.Equal(t, http.StatusForbidden, rr.Code, "request %d", i+1)
		assert.Empty(t, csrfCookiesIn(rr), "request %d", i+1)
	}
	assert.EqualValues(t, 1, st.calls.Load(), "one read, however many requests waited for it")

	// Past the deadline, the read still hanging: refused at once, no new read.
	rr := sessionRequests(t, h, http.MethodPost, 1)[0]
	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.EqualValues(t, 1, st.calls.Load(), "a read still in flight is not started again")

	// The read fails late, its deadline gone: the retry pause starts.
	close(st.release)
	require.Eventually(t, func() bool {
		p.loadMu.Lock()
		defer p.loadMu.Unlock()
		return p.loading == nil
	}, 10*time.Second, 5*time.Millisecond)
	rr = sessionRequests(t, h, http.MethodGet, 1)[0]
	assert.Empty(t, csrfCookiesIn(rr))
	assert.EqualValues(t, 1, st.calls.Load(), "inside the pause after a hung read no read is started")

	// After the pause, storage healthy: the next request loads the ring and
	// gets its token.
	ring := testCSRF(t).ring.Load().Encode()
	st.ring.Store(&ring)
	p.loadMu.Lock()
	p.retryAfterHang = time.Nanosecond
	p.loadTimeout = 10 * time.Second
	p.loadMu.Unlock()
	rr = sessionRequests(t, h, http.MethodGet, 1)[0]
	require.Len(t, csrfCookiesIn(rr), 1, "storage recovered: the ring loads and the token is issued")
	assert.EqualValues(t, 2, st.calls.Load())
	assert.NotNil(t, p.ring.Load())
}
