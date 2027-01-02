package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/server/middleware/csrfguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memKeyStore is an in-memory CSRFKeyStore. beforeCAS, when set, runs inside
// CompareAndSetSystemMetadata before the compare, to stage a concurrent writer.
type memKeyStore struct {
	mu        sync.Mutex
	rows      map[string]string
	beforeCAS func(s *memKeyStore)
	getErr    error
}

func newMemKeyStore() *memKeyStore { return &memKeyStore{rows: map[string]string{}} }

func (s *memKeyStore) GetSystemMetadata(_ context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return "", false, s.getErr
	}
	v, ok := s.rows[key]
	return v, ok, nil
}

func (s *memKeyStore) CompareAndSetSystemMetadata(_ context.Context, key, old string, oldFound bool, value string) (bool, error) {
	if hook := s.beforeCAS; hook != nil {
		s.beforeCAS = nil
		hook(s)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, found := s.rows[key]
	if found != oldFound || (found && cur != old) {
		return false, nil
	}
	s.rows[key] = value
	return true, nil
}

func TestLoadCSRFKeyring_CreatesOnceAndReloadsSameKey(t *testing.T) {
	st := newMemKeyStore()
	a, err := LoadCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	b, err := LoadCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	assert.Equal(t, a.Token("sess"), b.Token("sess"), "a restart (or a second replica) must mint the same token for the same session")
	assert.NotEqual(t, a.Token("sess"), a.Token("sess2"))
	assert.True(t, strings.HasPrefix(a.Token("sess"), "v1."))
}

// TestLoadCSRFKeyring_LosesRaceAdoptsWinner: two replicas starting at once
// settle on one ring.
func TestLoadCSRFKeyring_LosesRaceAdoptsWinner(t *testing.T) {
	st := newMemKeyStore()
	var winner *csrfguard.Keyring
	st.beforeCAS = func(s *memKeyStore) {
		var err error
		winner, err = csrfguard.NewKeyring(nil)
		require.NoError(t, err)
		s.rows[csrfKeyringMetadataKey] = winner.Encode()
	}
	got, err := LoadCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	assert.Equal(t, winner.Token("sess"), got.Token("sess"))
}

func TestLoadCSRFKeyring_StoreErrorFailsClosed(t *testing.T) {
	st := newMemKeyStore()
	st.getErr = errors.New("db down")
	_, err := LoadCSRFKeyring(context.Background(), st)
	require.Error(t, err)
}

// TestLoadCSRFKeyring_MalformedRowRefusedWithoutKeyMaterial: a damaged row is
// an error (never silently replaced), and the error text carries no key bytes.
func TestLoadCSRFKeyring_MalformedRowRefusedWithoutKeyMaterial(t *testing.T) {
	good, err := csrfguard.NewKeyring(nil)
	require.NoError(t, err)
	shortKey := `{"keys":[{"id":"0011aabb","key":"c2hvcnQ="}]}`
	cases := map[string]string{
		"not json":  "{",
		"no keys":   `{"keys":[]}`,
		"short key": shortKey,
		"bad id":    strings.Replace(good.Encode(), good.CurrentKeyID(), "ZZ.ZZZZZ", 1),
		"dup id":    `{"keys":[` + strings.TrimSuffix(strings.TrimPrefix(good.Encode(), `{"keys":[`), `]}`) + `,` + strings.TrimSuffix(strings.TrimPrefix(good.Encode(), `{"keys":[`), `]}`) + `]}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			st := newMemKeyStore()
			st.rows[csrfKeyringMetadataKey] = raw
			_, err := LoadCSRFKeyring(context.Background(), st)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "c2hvcnQ")
			assert.Equal(t, raw, st.rows[csrfKeyringMetadataKey], "a malformed ring must not be overwritten")
		})
	}
}

// TestRotateCSRFKeyring_OldTokensVerifyNewOnesUseNewKey: after a rotation the
// previous key still verifies (so open browsers are not refused) but is no
// longer current (so IssueCookie refreshes their cookie); a second rotation
// drops the oldest key.
func TestRotateCSRFKeyring_OldTokensVerifyNewOnesUseNewKey(t *testing.T) {
	st := newMemKeyStore()
	before, err := LoadCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	oldTok := before.Token("sess")

	after, err := RotateCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	assert.NotEqual(t, oldTok, after.Token("sess"))
	ok, current := after.Verify("sess", oldTok)
	assert.True(t, ok, "a token under the previous key must still verify")
	assert.False(t, current)
	ok, current = after.Verify("sess", after.Token("sess"))
	assert.True(t, ok)
	assert.True(t, current)

	reloaded, err := LoadCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	assert.Equal(t, after.Token("sess"), reloaded.Token("sess"))

	again, err := RotateCSRFKeyring(context.Background(), st)
	require.NoError(t, err)
	ok, _ = again.Verify("sess", oldTok)
	assert.False(t, ok, "a key two rotations old must be dropped")
	assert.Equal(t, csrfguard.MaxKeys, again.Len())
}

func TestCSRFKeyring_VerifyRejectsMalformed(t *testing.T) {
	ring, err := csrfguard.NewKeyring(nil)
	require.NoError(t, err)
	tok := ring.Token("sess")
	for _, bad := range []string{"", "v1", "v1.", "v2" + tok[2:], tok + "x", tok[:len(tok)-1], strings.Replace(tok, ring.CurrentKeyID(), "00000000", 1)} {
		ok, _ := ring.Verify("sess", bad)
		assert.False(t, ok, "%q must not verify", bad)
	}
}

// TestCSRFProtection_LoadsRingLazilyAndFailsClosed: while storage cannot hand
// out the ring, a cookie-authenticated change is refused and no token is
// issued (not even the handler's random one); once storage recovers the ring
// is loaded once and kept.
func TestCSRFProtection_LoadsRingLazilyAndFailsClosed(t *testing.T) {
	st := newMemKeyStore()
	st.getErr = errors.New("db down")
	p := NewCSRFProtection(st, false)

	login := p.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		SetSessionCookie(w, "sess", nil, false)
		SetCSRFCookie(w, "random-handler-value", false)
	}))
	rr := httptest.NewRecorder()
	login.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/auth/login", nil))
	assert.Empty(t, csrfCookiesIn(rr), "a token that can never verify must not be handed out")

	called := false
	guarded := p.Require(nextOK(&called))
	mutate := func(token string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets", nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"})
		req.Header.Set(CSRFHeaderName, token)
		rr := httptest.NewRecorder()
		guarded.ServeHTTP(rr, req)
		return rr.Code
	}
	assert.Equal(t, http.StatusForbidden, mutate("random-handler-value"))
	assert.False(t, called)

	st.mu.Lock()
	st.getErr = nil
	st.mu.Unlock()
	rr = httptest.NewRecorder()
	login.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/auth/login", nil))
	got := csrfCookiesIn(rr)
	require.Len(t, got, 1)
	assert.Equal(t, http.StatusOK, mutate(got[0].Value))

	// Loaded once and kept: a later storage failure does not unload it.
	st.mu.Lock()
	st.getErr = errors.New("db down again")
	st.mu.Unlock()
	assert.Equal(t, http.StatusOK, mutate(got[0].Value))
}

// ── IssueCookie ──────────────────────────────────────────────────────────────

func csrfCookiesIn(rr *httptest.ResponseRecorder) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == CSRFCookieName {
			out = append(out, c)
		}
	}
	return out
}

// TestIssueCookie_NewSessionGetsBoundToken: a handler that issues a session
// and a random csrf cookie (in either order) ends up sending exactly one
// csrf_token cookie, bound to the new session, with the session's Secure flag.
func TestIssueCookie_NewSessionGetsBoundToken(t *testing.T) {
	p := testCSRF(t)
	for _, csrfFirst := range []bool{false, true} {
		for _, secure := range []bool{false, true} {
			h := p.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if csrfFirst {
					SetCSRFCookie(w, "random-handler-value", secure)
				}
				exp := time.Now().Add(time.Hour)
				SetSessionCookie(w, "new-session", &exp, secure)
				if !csrfFirst {
					SetCSRFCookie(w, "random-handler-value", secure)
				}
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "old-session"})
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			got := csrfCookiesIn(rr)
			require.Len(t, got, 1, "csrfFirst=%v secure=%v", csrfFirst, secure)
			assert.Equal(t, p.ring.Load().Token("new-session"), got[0].Value)
			assert.Equal(t, secure, got[0].Secure)
			assert.False(t, got[0].HttpOnly, "the web client must be able to read the token")
			assert.Equal(t, http.SameSiteLaxMode, got[0].SameSite)
		}
	}
}

// panickingKeyStore panics in every storage read, as a fault-injected store does.
type panickingKeyStore struct{}

func (panickingKeyStore) GetSystemMetadata(context.Context, string) (string, bool, error) {
	panic("injected storage panic")
}

func (panickingKeyStore) CompareAndSetSystemMetadata(context.Context, string, string, bool, string) (bool, error) {
	panic("injected storage panic")
}

// TestIssueCookie_PanickingRingLoadAfterLoginDoesNotEscape: IssueCookie loads
// the ring after the handler created the session, so a panic in that read must
// leave the handler's response (200 and the session cookie) intact, with no
// token handed out, as an error does. Escaping, it became a 500 over a live
// session the client never received (#2844, TestUndeliveredSessionSweep).
func TestIssueCookie_PanickingRingLoadAfterLoginDoesNotEscape(t *testing.T) {
	p := NewCSRFProtection(panickingKeyStore{}, false)
	h := p.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		exp := time.Now().Add(time.Hour)
		SetSessionCookie(w, "new-session", &exp, false)
		SetCSRFCookie(w, "random-handler-value", false)
		w.WriteHeader(http.StatusOK)
	}))
	rr := httptest.NewRecorder()
	require.NotPanics(t, func() {
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/auth/login", nil))
	})
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Empty(t, csrfCookiesIn(rr), "no ring, no token: the handler's random value is dropped")
	assert.Nil(t, p.ring.Load())
}

// TestIssueCookie_ClearedSessionKeepsHandlerCookies: logout clears both
// cookies and IssueCookie must not put a token back.
func TestIssueCookie_ClearedSessionKeepsHandlerCookies(t *testing.T) {
	p := testCSRF(t)
	h := p.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ClearSessionCookie(w, false)
		ClearCSRFCookie(w, false)
	}))
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	got := csrfCookiesIn(rr)
	require.Len(t, got, 1)
	assert.Empty(t, got[0].Value)
	assert.Negative(t, got[0].MaxAge)
}

// TestIssueCookie_RefreshesStaleToken: a request whose csrf cookie is the old
// random double-submit value, a token under a rotated-out key, or missing gets
// the bound token; a request that already holds it gets no Set-Cookie.
func TestIssueCookie_RefreshesStaleToken(t *testing.T) {
	p := testCSRF(t)
	prev := p.ring.Load().Token("sess")
	rotated, err := csrfguard.NewKeyring(p.ring.Load())
	require.NoError(t, err)
	pr := csrfWithRing(rotated)

	cases := map[string]struct {
		prot   *CSRFProtection
		cookie string
		want   bool
	}{
		"legacy random":    {p, "0123456789abcdef", true},
		"missing":          {p, "", true},
		"current":          {p, p.ring.Load().Token("sess"), false},
		"previous key":     {pr, prev, true},
		"other session":    {p, p.ring.Load().Token("other"), true},
		"current, rotated": {pr, rotated.Token("sess"), false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := tc.prot.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
			req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"})
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: tc.cookie})
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			got := csrfCookiesIn(rr)
			if !tc.want {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, tc.prot.ring.Load().Token("sess"), got[0].Value)
		})
	}
}

// TestIssueCookie_NoSessionNoCookie: an anonymous or Bearer request gets no
// csrf cookie, and a handler that writes nothing still gets the refresh.
func TestIssueCookie_NoSessionNoCookie(t *testing.T) {
	p := testCSRF(t)
	h := p.IssueCookie(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Empty(t, csrfCookiesIn(rr))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	require.Len(t, csrfCookiesIn(rr), 1, "an empty handler response still carries the refresh")
}

// TestIssueCookie_KeepsFlusherAndUnwrap: streaming handlers keep working.
func TestIssueCookie_KeepsFlusherAndUnwrap(t *testing.T) {
	p := testCSRF(t)
	h := p.IssueCookie(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, ok := w.(http.Flusher)
		assert.True(t, ok)
		require.NoError(t, http.NewResponseController(w).Flush())
	}))
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess"})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	assert.True(t, rr.Flushed)
	require.Len(t, csrfCookiesIn(rr), 1, "the cookie must go out before the first flush")
}

// TestCSRFProtection_StoreIgnoringContextStaysInFlightPastDeadline pins the
// "Not covered" note of INV-MW-csrf-ring-load-single-flight as it is, not as a
// fix: a store read that ignores its context is still in flight after the load
// deadline. Until it returns, requests are refused at once and no second read
// starts, however long the retry pause is; when it returns a ring late, the
// ring is stored and the next request is served from it without another read.
func TestCSRFProtection_StoreIgnoringContextStaysInFlightPastDeadline(t *testing.T) {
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
	inFlight := func() bool {
		p.loadMu.Lock()
		defer p.loadMu.Unlock()
		return p.loading != nil
	}

	rr := sessionRequests(t, h, http.MethodPost, 1)[0]
	assert.Equal(t, http.StatusForbidden, rr.Code, "the waiter is released at the deadline, refused")
	assert.True(t, inFlight(), "the read ignored its context: still in flight past the deadline")

	// Well past the deadline, the read still out: refused at once, no second read.
	for i, rr := range sessionRequests(t, h, http.MethodPost, 4) {
		assert.Equal(t, http.StatusForbidden, rr.Code, "request %d", i+1)
		assert.Empty(t, csrfCookiesIn(rr), "request %d", i+1)
	}
	assert.EqualValues(t, 1, st.calls.Load(), "no new read while the first is in flight")
	assert.False(t, called)

	// The read returns a good ring late: stored, and the next request gets its token.
	ring := testCSRF(t).ring.Load().Encode()
	st.ring.Store(&ring)
	close(st.release)
	require.Eventually(t, func() bool { return !inFlight() && p.ring.Load() != nil },
		10*time.Second, 5*time.Millisecond, "a ring returned after the deadline is still stored")
	rr = sessionRequests(t, h, http.MethodGet, 1)[0]
	require.Len(t, csrfCookiesIn(rr), 1, "served from the late ring")
	assert.EqualValues(t, 1, st.calls.Load(), "no read after the late one")
}
