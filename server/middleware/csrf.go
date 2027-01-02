package middleware

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
)

// CSRFProtection binds the CSRF token to the session: the token is an HMAC of
// the session cookie's value under a server-held key (CSRFKeyring), so a value
// someone else chose or obtained for another session never verifies. This
// replaces the plain double-submit rule, where any value echoed in both the
// csrf_token cookie and the header passed — and a party able to set a cookie
// for the host (a sibling subdomain, a plain-HTTP hop) could choose it. It does
// not rely on the __Host- cookie prefix, so plain-HTTP installs keep working.
//
// Require checks the header (the rule itself is csrfguard.Check, which holds
// the HMAC compare and imports nothing from storage); IssueCookie hands the browser its token in the
// readable csrf_token cookie, which the web client echoes unchanged.
//
// The key ring is loaded from store on the first request that needs it and
// kept for the life of the process. Until a load succeeds nothing verifies:
// Require refuses and IssueCookie hands out no token (fail closed), and the
// next request tries again.
//
// One load runs at a time and every request that needs the ring meanwhile
// waits for that same load, at most until its deadline (single flight): a
// storage read that hangs costs one bounded wait shared by everyone, not one
// per request queued behind a lock (SUPERFAN-1231). A load that ran into its
// deadline is not retried for csrfKeyringRetryAfterHang; requests in between
// are refused at once. A load that fails fast is retried by the next request.
type CSRFProtection struct {
	store      CSRFKeyStore
	tlsEnabled bool
	ring       atomic.Pointer[csrfguard.Keyring]

	// loadTimeout and retryAfterHang default to csrfKeyringLoadTimeout and
	// csrfKeyringRetryAfterHang; tests shorten them.
	loadTimeout    time.Duration
	retryAfterHang time.Duration
	// loadStarted, when set, runs first in the load goroutine; a test blocks in it
	// to make the goroutine start late, as a loaded scheduler does.
	loadStarted func()

	loadMu   sync.Mutex
	loading  *csrfRingLoad // the load in flight, nil when none
	hungAt   time.Time     // when the last load ran into its deadline
	everHung bool
}

// csrfRingLoad is one load of the ring, shared by every request waiting for it.
type csrfRingLoad struct {
	done     chan struct{} // closed when the load has returned
	deadline time.Time     // no request waits for it beyond this
}

const (
	// csrfKeyringLoadTimeout bounds one attempt to read (or, on the very
	// first start, create) the stored key ring.
	csrfKeyringLoadTimeout = 10 * time.Second
	// csrfKeyringRetryAfterHang is how long after a load that ran into its
	// deadline requests are refused without starting another one.
	csrfKeyringRetryAfterHang = 5 * time.Second
)

// NewCSRFProtection returns the protection whose key ring lives in store.
// tlsEnabled is the configured half of the cookie's Secure decision (see
// RequestIsHTTPS).
func NewCSRFProtection(store CSRFKeyStore, tlsEnabled bool) *CSRFProtection {
	return &CSRFProtection{store: store, tlsEnabled: tlsEnabled}
}

// keyring returns the loaded ring, loading it first if needed; nil when it
// cannot be loaded.
func (p *CSRFProtection) keyring(ctx context.Context) *csrfguard.Keyring {
	if p == nil {
		return nil
	}
	if ring := p.ring.Load(); ring != nil {
		return ring
	}
	if p.store == nil {
		return nil
	}
	l := p.joinLoad(ctx)
	if l == nil {
		return p.ring.Load()
	}
	wait := time.NewTimer(time.Until(l.deadline))
	defer wait.Stop()
	select {
	case <-l.done:
	case <-wait.C:
	case <-ctx.Done():
	}
	// Only a ring a load stored: never one unverified, whatever ended the wait.
	return p.ring.Load()
}

// joinLoad returns the load in flight, starting one if none is; nil once the
// ring is loaded, or while a load that hung is inside its retry pause.
func (p *CSRFProtection) joinLoad(ctx context.Context) *csrfRingLoad {
	p.loadMu.Lock()
	defer p.loadMu.Unlock()
	if p.ring.Load() != nil {
		return nil
	}
	if p.loading != nil {
		return p.loading
	}
	if p.everHung && time.Since(p.hungAt) < p.retryPause() {
		return nil
	}
	l := &csrfRingLoad{done: make(chan struct{}), deadline: time.Now().Add(p.loadTimeoutOrDefault())}
	p.loading = l
	// The load outlives the request that started it (the others wait for it
	// too), so it keeps the request's values but not its cancellation.
	go p.load(context.WithoutCancel(ctx), l)
	return l
}

// load reads the ring for l and publishes the result before releasing its
// waiters.
func (p *CSRFProtection) load(ctx context.Context, l *csrfRingLoad) {
	if p.loadStarted != nil {
		p.loadStarted()
	}
	// The deadline the waiters were given, not a fresh timeout from now: a goroutine
	// scheduled late must not read past it, or a read released after the waiters
	// gave up would end with its context alive, not count as a hang, and the next
	// request would start a second read (#6466).
	ctx, cancel := context.WithDeadline(ctx, l.deadline)
	defer cancel()
	// IssueCookie loads the ring after a login handler has created the session,
	// so a panic in the storage read must not escape as a 500 that leaves a live
	// session the client never received (#2844), nor, now that the read runs
	// in its own goroutine, take the process down: it counts as "not loaded",
	// as an error does.
	var ring *csrfguard.Keyring
	var err error
	besteffort.Run(ctx, "middleware.CSRFProtection.keyring", func() error {
		ring, err = LoadCSRFKeyring(ctx, p.store)
		return nil
	})
	p.loadMu.Lock()
	switch {
	case err == nil && ring != nil:
		p.ring.Store(ring)
	case ctx.Err() != nil || !time.Now().Before(l.deadline):
		// The context's timer can lag the waiters' own at the same instant, so the
		// deadline itself decides too: a read that returns past it is a hang.
		p.hungAt, p.everHung = time.Now(), true
	}
	p.loading = nil
	p.loadMu.Unlock()
	close(l.done)
}

func (p *CSRFProtection) loadTimeoutOrDefault() time.Duration {
	if p.loadTimeout > 0 {
		return p.loadTimeout
	}
	return csrfKeyringLoadTimeout
}

func (p *CSRFProtection) retryPause() time.Duration {
	if p.retryAfterHang > 0 {
		return p.retryAfterHang
	}
	return csrfKeyringRetryAfterHang
}

// Require refuses a state-changing request that carries the session cookie
// unless its X-CSRF-Token header is the token bound to that session. A
// pure-Bearer caller (PAT, machine token, CI/API client) carries no session
// cookie and is immune to CSRF by construction: a browser can't be tricked into
// sending a custom header cross-site without this app's CORS config
// allowlisting the attacker's origin (it allowlists none). The csrf_token
// cookie itself is not consulted: it is only how the browser learns the token.
func (p *CSRFProtection) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ring *csrfguard.Keyring
		if csrfguard.Protected(r.Method) {
			if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
				// Load only when the rule will need it: a safe method or a
				// Bearer-only caller never touches storage.
				ring = p.keyring(r.Context())
			}
		}
		if refusal := csrfguard.Check(r, ring); refusal != "" {
			forbiddenResponse(w, refusal)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// IssueCookie makes every response hand the browser the token bound to its
// session, whichever handler wrote it:
//
//   - a response that sets a new session cookie (login, refresh, MFA/WebAuthn,
//     SSO/SAML, impersonation start and end) gets a csrf_token cookie bound to
//     that new session, replacing any csrf_token cookie the handler set;
//   - a response that clears the session cookie is left as the handler wrote it;
//   - any other response to a request carrying a session cookie whose csrf_token
//     cookie is not its bound token under the current key gets the bound token.
//     That is how browsers holding a token from before the session binding, or
//     from before a key rotation, pick up a valid one on their next request.
func (p *CSRFProtection) IssueCookie(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := &csrfCookieWriter{ResponseWriter: w, r: r, p: p}
		next.ServeHTTP(cw, r)
		// A handler that wrote nothing leaves the header to net/http, which
		// sends this same header map after we return.
		cw.bind()
	})
}

type csrfCookieWriter struct {
	http.ResponseWriter
	r     *http.Request
	p     *CSRFProtection
	bound bool
}

func (w *csrfCookieWriter) WriteHeader(code int) {
	w.bind()
	w.ResponseWriter.WriteHeader(code)
}

func (w *csrfCookieWriter) Write(b []byte) (int, error) {
	w.bind()
	return w.ResponseWriter.Write(b)
}

// Flush keeps streaming handlers (CSV exports) working through the wrapper.
func (w *csrfCookieWriter) Flush() {
	w.bind()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *csrfCookieWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// bind runs once, just before the header goes out.
func (w *csrfCookieWriter) bind() {
	if w.bound {
		return
	}
	w.bound = true
	h := w.Header()

	var newSession *http.Cookie
	csrfSet := false
	for _, line := range h.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			continue
		}
		switch c.Name {
		case SessionCookieName:
			newSession = c
		case CSRFCookieName:
			csrfSet = true
		}
	}

	if newSession != nil {
		if newSession.Value == "" || newSession.MaxAge < 0 {
			return // the session is being cleared; keep the handler's cookies
		}
		// The handler's random csrf_token never verifies; drop it even when
		// no ring is loaded, so the browser is never handed a dead token.
		dropSetCookies(h, CSRFCookieName)
		if ring := w.p.keyring(w.r.Context()); ring != nil {
			SetCSRFCookie(w.ResponseWriter, ring.Token(newSession.Value), newSession.Secure)
		}
		return
	}
	if csrfSet {
		return // the handler decided this response's csrf_token cookie itself
	}
	sess, err := w.r.Cookie(SessionCookieName)
	if err != nil || sess.Value == "" {
		return
	}
	ring := w.p.keyring(w.r.Context())
	if ring == nil {
		return
	}
	if cur, err := w.r.Cookie(CSRFCookieName); err == nil {
		if ok, current := ring.Verify(sess.Value, cur.Value); ok && current {
			return
		}
	}
	SetCSRFCookie(w.ResponseWriter, ring.Token(sess.Value), RequestIsHTTPS(w.r, w.p.tlsEnabled))
}
