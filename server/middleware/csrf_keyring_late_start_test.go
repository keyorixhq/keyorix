package middleware

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCSRFProtection_LateStartedLoadKeepsTheDeadlineTheWaitersUse (#6466): the load
// goroutine may be scheduled after the deadline its waiters were given. Its read
// must end at that same deadline, not a full timeout after the goroutine started:
// otherwise a read released after the waiters gave up returns with its context
// still alive, is not counted as a hang, and the next request starts a second read
// instead of being refused for the retry pause. No load is needed: the start is
// delayed by a hook, so the result does not depend on scheduling.
func TestCSRFProtection_LateStartedLoadKeepsTheDeadlineTheWaitersUse(t *testing.T) {
	t.Parallel()
	st := &hangingKeyStore{release: make(chan struct{})}
	start := make(chan struct{})
	t.Cleanup(func() {
		for _, ch := range []chan struct{}{start, st.release} {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	})
	p := NewCSRFProtection(st, false)
	p.loadTimeout = 50 * time.Millisecond
	p.retryAfterHang = time.Hour
	p.loadStarted = func() { <-start }
	called := false
	h := p.IssueCookie(p.Require(nextOK(&called)))

	// The waiters give up at the load's deadline while its goroutine has not started.
	rr := sessionRequests(t, h, http.MethodPost, 1)[0]
	assert.Equal(t, http.StatusForbidden, rr.Code)

	// The goroutine starts well after that deadline and its read is released at once.
	close(start)
	close(st.release)
	require.Eventually(t, func() bool {
		p.loadMu.Lock()
		defer p.loadMu.Unlock()
		return p.loading == nil
	}, 10*time.Second, 5*time.Millisecond)
	readsBefore := st.calls.Load()

	rr = sessionRequests(t, h, http.MethodGet, 1)[0]
	assert.Empty(t, csrfCookiesIn(rr))
	assert.Equal(t, readsBefore, st.calls.Load(), "the load ran past its deadline: no second read starts inside the retry pause")
	assert.Nil(t, p.ring.Load())
}
