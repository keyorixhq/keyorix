//go:build timingcheck

package timingcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	kxhttp "github.com/keyorixhq/keyorix/server/http"
)

// The HTTP targets send requests to a real in-process Keyorix router over loopback TCP
// and time each request on the client with the monotonic clock.
//
// The auth endpoints are rate limited per client IP by design (invalid-token burst of
// 10 then 1/s with a negative cache; 10 logins per 15 minutes). A throttled 429 mixed
// into one class would be measured as a "leak", so: every request carries a fresh
// random token, the router trusts 127.0.0.1 as a proxy and each request claims a
// source address through X-Forwarded-For so that no address sends more than perIP
// requests (this works on every OS, unlike binding many loopback source addresses),
// and the harness refuses to give a verdict when the status codes of a class differ
// from the expected one (Target.CheckOutcome). The proxy-header parsing is part of
// the timed path of both classes alike. It does not change what is compared.

const perIP = 8

// xffRotator hands out one private address per perIP requests. The counter is
// process-wide: the limiters are shared by every router built in this process, so an
// address must never be handed out twice, not even to a later fixture.
type xffRotator struct{}

var xffCount atomic.Int64

func (r *xffRotator) next() string {
	idx := int(xffCount.Add(1)-1) / perIP
	return fmt.Sprintf("10.%d.%d.%d", (idx/65536)%256, (idx/256)%256, idx%256)
}

type httpFixture struct {
	srv     *httptest.Server
	core    *core.KeyorixCore
	session string
	pat     string
	client  *http.Client
	rot     *xffRotator
}

func newHTTPFixture(tb testing.TB) (*httpFixture, error) {
	core.SetBcryptCostForTesting(bcrypt.MinCost)
	c := seedCore(tb)
	ctx := context.Background()
	session, _, err := c.Login(ctx, &core.LoginRequest{Username: "timingadmin", Password: "TimingPassword123!"})
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	pat, err := c.CreateOwnPAT(ctx, session.UserID, "timing-pat", nil, nil, 0, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("create PAT: %w", err)
	}
	cfg := &config.Config{}
	cfg.Server.HTTP.TrustedProxies = []string{"127.0.0.1", "::1"}
	router, err := kxhttp.NewRouter(cfg, c)
	if err != nil {
		return nil, fmt.Errorf("router: %w", err)
	}
	f := &httpFixture{srv: httptest.NewServer(router), core: c, session: session.SessionToken, pat: pat.PlainToken, rot: &xffRotator{}}
	f.client = &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return f, nil
}

func (f *httpFixture) close() {
	f.client.CloseIdleConnections()
	f.srv.Close()
}

// randLike returns a random string of the same length as ref, drawn from the
// alphabet of ref, never equal to ref.
func randLike(ref string) string {
	seen := map[rune]bool{}
	var alpha []rune
	for _, r := range ref {
		if !seen[r] {
			seen[r] = true
			alpha = append(alpha, r)
		}
	}
	buf := make([]byte, len(ref))
	_, _ = rand.Read(buf)
	out := []rune(ref)
	for i := range out {
		out[i] = alpha[int(buf[i])%len(alpha)]
	}
	return string(out)
}

// headRandomTail keeps all but the last tail characters of ref and randomises the
// rest. Every call returns a NEW string, so class A never repeats a token: a repeated
// invalid token would be served from the negative cache and be measured as a "leak".
func headRandomTail(ref string, tail int) string {
	return ref[:len(ref)-tail] + randLike(ref)[len(ref)-tail:]
}

type httpInstance struct {
	f    *httpFixture
	prep func(c Class) *http.Request
	req  *http.Request
}

func (h *httpInstance) Prepare(c Class) {
	h.req = h.prep(c)
	h.req.Header.Set("X-Forwarded-For", h.f.rot.next())
}

func (h *httpInstance) Do() int {
	resp, err := h.f.client.Do(h.req)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (f *httpFixture) bearer(token string) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/api/v1/auth/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func (f *httpFixture) login(user, password string) *http.Request {
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)
	// /auth/login is mounted at the router root (server/http/router.go), not under
	// /api/v1: that prefix is behind the auth middleware and answers 401 "missing
	// authorization header" to both classes without ever reaching the login handler.
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/auth/login", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func httpTarget(name string, codes []string, a, b string, n, wantA, wantB int,
	prep func(f *httpFixture) func(c Class) *http.Request, tb testing.TB) Target {
	return Target{
		Name: name, Surface: SurfaceHTTP, Kind: KindTarget, Code: codes, ClassA: a, ClassB: b,
		N: n, Batch: 1, CheckOutcome: true, WantA: wantA, WantB: wantB,
		New: func() (Instance, func(), error) {
			f, err := newHTTPFixture(tb)
			if err != nil {
				return nil, nil, err
			}
			return &httpInstance{f: f, prep: prep(f)}, f.close, nil
		},
	}
}

// httpControls are the NULL and POSITIVE controls of the HTTP surface. The positive
// control plants a delay that depends on class A only (a server-side
// handler cannot be planted without touching product code, so the planted effect is a
// busy-wait of class A inside the timed region, which exercises the whole client
// path: scheduling, connection setup, the harness's own noise).
func httpControls(n int, tb testing.TB) []Target {
	mk := func(name, kind string, planted bool) Target {
		t := httpTarget(name, nil, "random bearer token", "random bearer token (same class)", n, 401, 401,
			func(f *httpFixture) func(Class) *http.Request {
				return func(Class) *http.Request { return f.bearer(randLike(f.session)) }
			}, tb)
		t.Kind = kind
		if planted {
			t.ClassA, t.ClassB = "random bearer token + planted extra work in the timed region", "random bearer token"
			t.PlantedEffectN = "class A spins ~50us inside the timed region before the request"
			inner := t.New
			t.New = func() (Instance, func(), error) {
				in, cl, err := inner()
				if err != nil {
					return nil, nil, err
				}
				return &plantedHTTP{httpInstance: in.(*httpInstance)}, cl, nil
			}
		}
		return t
	}
	return []Target{
		mk("control/null/http", KindControlNull, false),
		mk("control/positive/http", KindControlPositive, true),
	}
}

// plantedHTTP adds a class-dependent delay inside the timed region.
type plantedHTTP struct {
	*httpInstance
	slow bool
}

func (p *plantedHTTP) Prepare(c Class) { p.slow = c == ClassA; p.httpInstance.Prepare(c) }
func (p *plantedHTTP) Do() int {
	if p.slow {
		for t0 := time.Now(); time.Since(t0) < 50*time.Microsecond; {
		}
	}
	return p.httpInstance.Do()
}

func httpTargets(n int, tb testing.TB) []Target {
	return []Target{
		httpTarget("http/bearer-session", []string{
			"server/middleware/auth.go:480", "server/middleware/auth.go:1951",
			"internal/storage/store/local_auth.go:366",
		}, "real session token head, last 8 chars random", "random token of the same length", n, 401, 401,
			func(f *httpFixture) func(Class) *http.Request {
				return func(c Class) *http.Request {
					if c == ClassA {
						return f.bearer(headRandomTail(f.session, 8))
					}
					return f.bearer(randLike(f.session))
				}
			}, tb),
		httpTarget("http/bearer-pat", []string{
			"server/middleware/auth.go:430", "internal/core/pat.go:326",
		}, "real PAT head, last 8 chars random", "random kx_pat_ token of the same length", n, 401, 401,
			func(f *httpFixture) func(Class) *http.Request {
				return func(c Class) *http.Request {
					if c == ClassA {
						return f.bearer(headRandomTail(f.pat, 8))
					}
					return f.bearer("kx_pat_" + randLike(strings.TrimPrefix(f.pat, "kx_pat_")))
				}
			}, tb),
		httpTarget("http/login-existence", []string{
			"internal/core/auth.go:49", "internal/core/auth.go:54", "internal/storage/store/local_auth.go:77",
		}, "existing user, wrong password", "missing user, wrong password", n, 401, 401,
			func(f *httpFixture) func(Class) *http.Request {
				return func(c Class) *http.Request {
					if c == ClassA {
						return f.login("timingadmin", "wrong-"+randLike("0123456789abcdef0123"))
					}
					// "nouser-"+4 random chars is 11 chars, the length of "timingadmin": the
					// request body size must not differ by class.
					return f.login("nouser-"+randLike("0123"), "wrong-"+randLike("0123456789abcdef0123"))
				}
			}, tb),
	}
}

// TestHTTPLoginTarget_ReachesLoginHandler proves class A of http/login-existence gets
// past the auth middleware into the login handler and runs the production failed-login
// counting. A 401 alone proves nothing here: a request that never reaches the handler
// ("missing authorization header") answers the same 401 to both classes. It needs no
// TIMING_CHECK.
func TestHTTPLoginTarget_ReachesLoginHandler(t *testing.T) {
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	log.SetOutput(io.Discard)
	var login Target
	for _, tg := range httpTargets(10, t) {
		if tg.Name == "http/login-existence" {
			login = tg
		}
	}
	if login.New == nil {
		t.Fatal("http/login-existence target not found")
	}
	inst, cleanup, err := login.New()
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	const attempts = 20
	for range attempts {
		inst.Prepare(ClassA)
		if got := inst.Do(); got != 401 {
			t.Fatalf("class A status %d, want 401", got)
		}
	}
	hi, ok := inst.(*httpInstance)
	if !ok {
		t.Fatalf("unexpected instance type %T", inst)
	}
	u, err := hi.f.core.Storage().GetUserByUsername(context.Background(), "timingadmin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if u.FailedLoginAttempts != attempts {
		t.Errorf("FailedLoginAttempts = %d, want %d: class A requests did not reach the login handler", u.FailedLoginAttempts, attempts)
	}
	if u.LoginLockedUntil != nil {
		t.Errorf("LoginLockedUntil = %v, want nil", u.LoginLockedUntil)
	}
}
