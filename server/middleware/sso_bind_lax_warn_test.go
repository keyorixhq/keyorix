package middleware

import (
	"bytes"
	"log"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// ssoWarnLogBuffer is a log sink safe for concurrent Write and read: goroutines of
// other tests may still log after their test ended (see
// server/admin/locked_log_capture_test.go).
type ssoWarnLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *ssoWarnLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// lines returns the logged lines that contain substr.
func (b *ssoWarnLogBuffer) lines(substr string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for l := range strings.SplitSeq(b.buf.String(), "\n") {
		if strings.Contains(l, substr) {
			out = append(out, l)
		}
	}
	return out
}

func captureSSOWarnLog(t *testing.T) *ssoWarnLogBuffer {
	t.Helper()
	b := &ssoWarnLogBuffer{}
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ssoBindLaxWarnedAt.Store(0)
	t.Cleanup(func() { ssoBindLaxWarnedAt.Store(0) })
	return b
}

const laxWarnMarker = "server.http.trusted_proxies"

// A SAML binding cookie that falls back to SameSite=Lax (the request is not HTTPS)
// makes the ACS fail closed; the operator gets one WARN naming the causes and the
// trusted_proxies setting, not one per request, and never the cookie value.
func TestSSOBindCookie_LaxFallbackWarnsOncePerInterval(t *testing.T) {
	b := captureSSOWarnLog(t)
	const value = "relay-state-must-not-be-logged"

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { SetSSOBindCookie(httptest.NewRecorder(), value, true, false) })
	}
	wg.Wait()
	for range 5 {
		SetSSOBindCookie(httptest.NewRecorder(), value, true, false)
	}

	got := b.lines(laxWarnMarker)
	if assert.Len(t, got, 1, "repeated downgraded requests must log exactly one WARN") {
		assert.Contains(t, got[0], "WARNING:")
		assert.Contains(t, got[0], "plain HTTP")
		assert.NotContains(t, got[0], value, "the warning must not carry the cookie value")
		assert.NotContains(t, got[0], SSOBindCookieName, "the warning must not name the cookie")
	}

	// After the interval the condition is reported again.
	ssoBindLaxWarnedAt.Store(time.Now().Add(-ssoBindLaxWarnEvery - time.Second).UnixNano())
	SetSSOBindCookie(httptest.NewRecorder(), value, true, false)
	assert.Len(t, b.lines(laxWarnMarker), 2)
}

// No warning when nothing is downgraded: SAML over HTTPS gets SameSite=None, and an
// OIDC cookie is Lax by design (its callback is a top-level GET).
func TestSSOBindCookie_NoLaxWarningWhenSecureOrOIDC(t *testing.T) {
	b := captureSSOWarnLog(t)
	for range 3 {
		SetSSOBindCookie(httptest.NewRecorder(), "v", true, true)
		SetSSOBindCookie(httptest.NewRecorder(), "v", false, true)
		SetSSOBindCookie(httptest.NewRecorder(), "v", false, false)
		ClearSSOBindCookie(httptest.NewRecorder(), true, false)
	}
	assert.Empty(t, b.lines(laxWarnMarker))
}
