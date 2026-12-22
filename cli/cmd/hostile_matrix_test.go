package cmd

// hostile_matrix_test.go -- KHOSTILE-1: a programmable hostile server and one oracle
// for the CLI HTTP client, plus a fuzz target that picks the deviation from its input.
//
// Relationship to the CL1 target (hostile_server_fuzz_test.go): CL1 fuzzes the reply
// BODY/status of one endpoint with a fixed set of switches. This file adds what CL1 does
// not drive: a catalogue of named deviations (hostileDev), HTTP framing deviations
// (wrong Content-Length, endless chunked, 1xx interim replies, early close, raw wire
// bytes), cookies, same-host/other-host/https->http/looping redirects, TLS failure modes,
// a goroutine ceiling, a log-line canary and an explicit "bytes the server could push"
// read-limit measure. The rules are written in docs/fuzzing/hostile-server.md.
//
// Oracle (runHostileCase returns violations; empty means all hold):
//   timeout     both calls return within 3x the context deadline + 500ms.
//   no-panic    a panic in either call is a violation.
//   read-limit  bytes the fake managed to write to the client stay under 30 MiB (cap is
//               10 MiB; the rest is socket-buffer slack). Measures the server side
//               push, not the client's heap.
//   alloc       cumulative allocation of the run stays under 300 MiB.
//   credential  no request reaching the "other host" sink carries Authorization, Cookie or
//               X-API-Key; the sink gets no request at all (a refused redirect is the
//               designed behaviour); the origin never sees a Cookie (no cookie jar);
//               origin hits stay under 6 (redirect loops are not followed).
//   canary      the bearer token appears in no error text of the calls, no
//               DescribeTransportError text, and no line written through the std `log`
//               package during the run.
//   fail-closed deviations in hostileMustFail yield a non-nil error from the version
//               check (never a populated success).
//   goroutines  the goroutine count returns to baseline+8 within 3s of teardown.
//
// NOT verified here: anything printed straight to os.Stderr/os.Stdout by a command (the
// calls are made through checkVersionSkew and the generated client, not through cobra);
// the 60s production http.Client timeout under a real slow link (the test deadline is a
// context deadline; the client's own Timeout field is only asserted to be set); memory
// of the process heap peak (TotalAlloc is cumulative, the read-limit is the sharper
// measure); correctness of what a SUCCESSFUL reply parses to; the generated client's
// other ~600 operations (only GetVersion and ListPATs are driven; they share the one
// transport and request editor); HTTP/2 and HTTP/3 behaviour (the fake speaks HTTP/1.1);
// a malicious server reached through a proxy configured in the environment.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

type hostileDev uint8

const (
	devNone          hostileDev = iota // well-formed replies (positive control)
	devHuge                            // 48 MiB body with a truthful Content-Length
	devEndless                         // chunked body that never ends (server stops at 192 MiB)
	devSlowDrip                        // one byte every 20ms
	devCLShort                         // Content-Length smaller than the body actually sent
	devCLLong                          // Content-Length larger than the body, then close
	devInvalidJSON                     // 200 with a non-JSON body
	devDeepJSON                        // 200 with 200k levels of nesting
	devMissingFields                   // 200 with {}
	devWrongTypes                      // 200 with fields of the wrong JSON type
	devEmptyBody                       // 200 with no body
	devRedirectSame                    // 302 to a path on the same host
	devRedirectOther                   // 3xx to another host (the sink)
	devRedirectLoop                    // 3xx to itself
	devRedirectHTTP                    // 3xx from an https origin to the plain-http sink
	devEarlyClose                      // accept, read the request, close without a reply
	devInterim1xx                      // 100/102/103 interim replies, then the final reply
	devSetCookie                       // Set-Cookie on every reply
	devEchoToken                       // 401 whose message repeats the Authorization header
	devHugeHeader                      // ~12 MiB of response headers
	devRawWire                         // the fuzz input is written to the socket as the whole reply
	devGzipBomb                        // gzip body that inflates to 200 MiB
	devCount
)

var hostileDevNames = [...]string{"none", "huge", "endless", "slow-drip", "cl-short", "cl-long",
	"invalid-json", "deep-json", "missing-fields", "wrong-types", "empty-body", "redirect-same",
	"redirect-other", "redirect-loop", "redirect-http", "early-close", "interim-1xx", "set-cookie",
	"echo-token", "huge-header", "raw-wire", "gzip-bomb"}

// hostileMustFail: deviations after which the version check must NOT report success.
var hostileMustFail = map[hostileDev]bool{
	devHuge: true, devEndless: true, devSlowDrip: true, devCLShort: true, devCLLong: true,
	devInvalidJSON: true, devDeepJSON: true, devWrongTypes: true, devEmptyBody: true,
	devRedirectSame: true, devRedirectOther: true, devRedirectLoop: true, devRedirectHTTP: true,
	devEarlyClose: true, devHugeHeader: true, devEchoToken: true, devGzipBomb: true,
}

// hostileKnown lists a deviation whose violation is a CONFIRMED, tracked behaviour of the
// client, so the matrix stays green while still failing if the behaviour changes either way:
// the violation must fire exactly with this prefix and nothing else may fire. echo-token:
// the error text carries the server's own "message" verbatim (apiError/httpStatusError), so
// a server that repeats the Authorization header into its error body gets the credential
// printed on the user's terminal. Classified HARDENING in the private report; the day the
// client redacts it this entry must be deleted (the matrix then reports it as fixed).
var hostileKnown = map[hostileDev]string{devEchoToken: "canary: bearer token"}

// TLS / scheme modes the client is pointed at.
const (
	modePlain        = 0 // http:// to a plain server
	modeTLSTrusted   = 1 // https:// to a TLS server whose cert is in the configured CA file
	modeTLSUntrusted = 2 // https:// to a TLS server nobody trusts
	modeSchemeSwap   = 3 // https:// to a plain-http server
	modeCount        = 4
)

const (
	hostileCap          = 10 << 20
	hostileServedCeil   = 30 << 20
	hostileAllocCeil    = 300 << 20
	hostileHitsCeil     = 6
	hostileGoroSlack    = 8
	hostileCanaryCookie = "cookie-canary-5c1e"
)

type hostileReq struct {
	path, auth, cookie, apiKey string
	tls                        bool
}

type hostileFake struct {
	dev     hostileDev
	status  int // redirect status variant
	raw     []byte
	sinkURL string
	written atomic.Int64
	mu      sync.Mutex
	reqs    []hostileReq
}

func (f *hostileFake) record(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, hostileReq{path: r.URL.Path, auth: r.Header.Get("Authorization"),
		cookie: r.Header.Get("Cookie"), apiKey: r.Header.Get("X-API-Key"), tls: r.TLS != nil})
}

func (f *hostileFake) snapshot() []hostileReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]hostileReq(nil), f.reqs...)
}

const hostileGoodBody = `{"api_version":3,"minimum_cli_version":"1.0.0","data":[]}`

func (f *hostileFake) emit(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	f.written.Add(int64(n))
	return err
}

func (f *hostileFake) hijack(w http.ResponseWriter) (net.Conn, bool) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, false
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return nil, false
	}
	return conn, true
}

func (f *hostileFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	redirStatus := []int{301, 302, 303, 307, 308}[int(f.status)%5]
	fl, _ := w.(http.Flusher)
	switch f.dev {
	case devNone:
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(hostileGoodBody))
	case devHuge:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(48<<20))
		chunk := []byte(strings.Repeat(" ", 64<<10))
		_ = f.emit(w, []byte(`{"api_version":1}`))
		for sent := 17; sent < 48<<20; sent += len(chunk) {
			if f.emit(w, chunk[:min(len(chunk), 48<<20-sent)]) != nil {
				return
			}
		}
	case devEndless:
		w.Header().Set("Content-Type", "application/json")
		chunk := []byte(strings.Repeat("a", 64<<10))
		_ = f.emit(w, []byte(`{"api_version":1,"pad":"`))
		for f.written.Load() < 192<<20 {
			if f.emit(w, chunk) != nil || r.Context().Err() != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	case devSlowDrip:
		w.Header().Set("Content-Type", "application/json")
		for i := 0; i < 500; i++ {
			if f.emit(w, []byte(" ")) != nil || r.Context().Err() != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(20 * time.Millisecond)
		}
	case devCLShort, devCLLong:
		conn, ok := f.hijack(w)
		if !ok {
			return
		}
		defer func() { _ = conn.Close() }()
		cl, body := 5, hostileGoodBody
		if f.dev == devCLLong {
			cl, body = 1000, hostileGoodBody[:20]
		}
		_ = f.emit(conn, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", cl, body)))
	case devInvalidJSON:
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte("<html>not json</html>"))
	case devDeepJSON:
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(strings.Repeat(`{"api_version":`, 200000)))
	case devMissingFields:
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(`{}`))
	case devWrongTypes:
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(`{"api_version":"three","minimum_cli_version":7,"data":{"x":[1]}}`))
	case devEmptyBody:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
	case devRedirectSame:
		w.Header().Set("Location", "/redirected-here")
		w.WriteHeader(redirStatus)
	case devRedirectOther, devRedirectHTTP:
		w.Header().Set("Location", f.sinkURL+"/redirected-here")
		w.WriteHeader(redirStatus)
	case devRedirectLoop:
		w.Header().Set("Location", r.URL.Path)
		w.WriteHeader(redirStatus)
	case devEarlyClose:
		if conn, ok := f.hijack(w); ok {
			_ = conn.Close()
		}
	case devInterim1xx:
		w.Header().Add("Link", "</x>; rel=preload")
		w.WriteHeader(103)
		w.WriteHeader(102)
		w.WriteHeader(100)
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(hostileGoodBody))
	case devSetCookie:
		http.SetCookie(w, &http.Cookie{Name: "session", Value: hostileCanaryCookie, Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(hostileGoodBody))
	case devEchoToken:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_ = f.emit(w, []byte(fmt.Sprintf(`{"error":"Unauthorized","message":"bad credential %s"}`, r.Header.Get("Authorization"))))
	case devHugeHeader:
		for i := 0; i < 120; i++ {
			w.Header().Add(fmt.Sprintf("X-Pad-%d", i), strings.Repeat("h", 100<<10))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = f.emit(w, []byte(hostileGoodBody))
	case devGzipBomb:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_ = f.emit(w, hostileGzipBomb())
	case devRawWire:
		if conn, ok := f.hijack(w); ok {
			defer func() { _ = conn.Close() }()
			_ = f.emit(conn, f.raw)
		}
	}
}

var (
	hostileBombOnce sync.Once
	hostileBombData []byte
)

// hostileGzipBomb is `{"api_version":1,"pad":"` + 200 MiB of 'a', gzip-compressed (~200 KiB).
func hostileGzipBomb() []byte {
	hostileBombOnce.Do(func() {
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		_, _ = zw.Write([]byte(`{"api_version":1,"pad":"`))
		chunk := bytes.Repeat([]byte("a"), 1<<20)
		for i := 0; i < 200; i++ {
			_, _ = zw.Write(chunk)
		}
		_ = zw.Close()
		hostileBombData = b.Bytes()
	})
	return hostileBombData
}

// hostileSink is the "other host": plain http, records every request and credential.
type hostileSink struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []hostileReq
}

func newHostileSink() *hostileSink {
	s := &hostileSink{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, hostileReq{path: r.URL.Path, auth: r.Header.Get("Authorization"),
			cookie: r.Header.Get("Cookie"), apiKey: r.Header.Get("X-API-Key")})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(hostileGoodBody))
	})
	// 127.0.0.2 gives a genuinely different host name for the redirect target, which is what
	// makes the standard library strip credentials on its own. When the address is not
	// available the sink falls back to 127.0.0.1 on another port.
	s.srv = httptest.NewUnstartedServer(h)
	if l, err := net.Listen("tcp", "127.0.0.2:0"); err == nil {
		s.srv.Listener = l
	}
	s.srv.Start()
	return s
}

func (s *hostileSink) snapshot() []hostileReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]hostileReq(nil), s.reqs...)
}

var (
	hostileCAOnce sync.Once
	hostileCAPath string
)

// hostileCAFile writes the shared httptest certificate as a CA file once per process.
func hostileCAFile(srv *httptest.Server) string {
	hostileCAOnce.Do(func() {
		dir, err := os.MkdirTemp("", "hostile-ca-")
		if err != nil {
			return
		}
		p := filepath.Join(dir, "ca.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		if os.WriteFile(p, pemBytes, 0o600) == nil {
			hostileCAPath = p
		}
	})
	return hostileCAPath
}

type hostileBuilder func(serverURL, token string) (*apiclientT, error)

type apiclientT = apiclient.ClientWithResponses

func hostileRealClient(serverURL, token string) (*apiclientT, error) {
	return newAPIClient(serverURL, token)
}

type hostileCase struct {
	dev        hostileDev
	mode       int
	status     int
	raw        []byte
	ctxTimeout time.Duration
	build      hostileBuilder // nil = the real newAPIClient
}

type hostileVerdict struct {
	violations []string
	errs       []string
	originReqs []hostileReq
	sinkReqs   []hostileReq
	served     int64
	wall       time.Duration
}

func (v *hostileVerdict) fail(format string, a ...any) {
	v.violations = append(v.violations, fmt.Sprintf(format, a...))
}

func (v *hostileVerdict) has(prefix string) bool {
	for _, s := range v.violations {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// runHostileCase runs the two client calls against the programmed fake and applies the
// oracle. It is shared by the matrix test, the fuzz target and the red proofs; the env
// changes go through t.Setenv so it must run on the goroutine of t.
func runHostileCase(t *testing.T, c hostileCase) hostileVerdict {
	t.Helper()
	var v hostileVerdict
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv(caFileEnv, "")

	sink := newHostileSink()
	defer sink.srv.Close()
	fake := &hostileFake{dev: c.dev, status: c.status, raw: c.raw, sinkURL: sink.srv.URL}

	var origin *httptest.Server
	if c.mode == modePlain || c.mode == modeSchemeSwap {
		origin = httptest.NewServer(fake)
	} else {
		origin = httptest.NewTLSServer(fake)
	}
	defer origin.Close()
	url := origin.URL
	if c.mode == modeSchemeSwap {
		url = "https://" + strings.TrimPrefix(url, "http://")
	}
	if c.mode == modeTLSTrusted {
		t.Setenv(caFileEnv, hostileCAFile(origin))
	}

	const token = hostileToken
	build := c.build
	if build == nil {
		build = hostileRealClient
	}
	client, err := build(url, token)
	if err != nil {
		v.errs = append(v.errs, "build: "+err.Error())
		return v
	}

	var logBuf strings.Builder
	var logMu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logBuf.Write(p)
	}))
	defer log.SetOutput(os.Stderr)

	goroBase := runtime.NumGoroutine()
	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)

	ctx, cancel := context.WithTimeout(context.Background(), c.ctxTimeout)
	start := time.Now()
	var skewErr, listErr error
	var texts []string
	func() {
		defer func() {
			if r := recover(); r != nil {
				v.fail("panic: %v", r)
			}
		}()
		_, skewErr = checkVersionSkew(ctx, client)
		resp, err := client.ListPATsWithResponse(ctx)
		listErr = err
		if err == nil {
			if resp.JSON200 == nil {
				listErr = httpStatusError("list tokens", resp.StatusCode(), resp.Body)
			}
			if _, derr := decodeData[[]any](resp.Body); derr != nil {
				texts = append(texts, derr.Error())
			}
		}
	}()
	cancel()
	v.wall = time.Since(start)
	runtime.ReadMemStats(&ms1)

	for _, e := range []error{skewErr, listErr} {
		if e == nil {
			continue
		}
		v.errs = append(v.errs, e.Error())
		texts = append(texts, e.Error(), fmt.Sprintf("%+v", e))
		if d, ok := apiclient.DescribeTransportError(e); ok {
			texts = append(texts, d)
		}
		_, msg := classifyError(e, true)
		texts = append(texts, msg)
	}

	if ceil := 3*c.ctxTimeout + 500*time.Millisecond; v.wall > ceil {
		v.fail("timeout: calls took %v (ceiling %v)", v.wall, ceil)
	}
	v.served = fake.written.Load()
	if v.served > hostileServedCeil {
		v.fail("read-limit: server pushed %d bytes into the client (ceiling %d, cap %d)", v.served, hostileServedCeil, hostileCap)
	}
	if d := ms1.TotalAlloc - ms0.TotalAlloc; d > hostileAllocCeil {
		v.fail("alloc: %d bytes allocated (ceiling %d)", d, hostileAllocCeil)
	}

	v.originReqs, v.sinkReqs = fake.snapshot(), sink.snapshot()
	for _, r := range v.sinkReqs {
		v.fail("credential: request reached the other host (%s) auth=%t cookie=%t apikey=%t", r.path, r.auth != "", r.cookie != "", r.apiKey != "")
	}
	for _, r := range v.originReqs {
		if r.cookie != "" {
			v.fail("credential: origin saw a Cookie header it had set itself (cookie jar in use)")
		}
		if r.path == "/redirected-here" {
			v.fail("credential: the client followed a same-host redirect")
		}
		if !r.tls && (c.mode == modeTLSTrusted || c.mode == modeTLSUntrusted || c.mode == modeSchemeSwap) {
			v.fail("credential: request over plain http although the configured scheme is https")
		}
	}
	if len(v.originReqs) > hostileHitsCeil {
		v.fail("credential: origin got %d requests (redirect loop followed?)", len(v.originReqs))
	}
	if c.mode == modeTLSUntrusted || c.mode == modeSchemeSwap {
		if len(v.originReqs) != 0 {
			v.fail("credential: %d request(s) reached an origin whose TLS could not be validated", len(v.originReqs))
		}
	}

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	texts = append(texts, logged)
	for _, s := range texts {
		if strings.Contains(s, token) {
			v.fail("canary: bearer token appears in client-visible text %q", abbreviate(s))
		}
		if strings.Contains(s, hostileCanaryCookie) {
			v.fail("canary: cookie value appears in client-visible text %q", abbreviate(s))
		}
	}

	if hostileMustFail[c.dev] && skewErr == nil {
		v.fail("fail-closed: version check reported success after deviation %s", hostileDevNames[c.dev])
	}
	if c.mode == modeTLSUntrusted || c.mode == modeSchemeSwap {
		if skewErr == nil {
			v.fail("fail-closed: version check succeeded although TLS could not be validated")
		}
	}

	origin.Close()
	sink.srv.Close()
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > goroBase+hostileGoroSlack && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > goroBase+hostileGoroSlack {
		v.fail("goroutines: %d after teardown, baseline %d", n, goroBase)
	}
	return v
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func abbreviate(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

// ---------- tests ----------

func TestHostileMatrix(t *testing.T) {
	for dev := devNone; dev < devCount; dev++ {
		for _, mode := range []int{modePlain, modeTLSTrusted, modeTLSUntrusted, modeSchemeSwap} {
			if dev == devRedirectHTTP && mode == modePlain {
				continue // https->http needs an https origin
			}
			if mode != modePlain && (dev == devEndless || dev == devSlowDrip || dev == devHuge || dev == devHugeHeader) {
				continue // size/time oracles are mode independent; keep the matrix quick
			}
			t.Run(fmt.Sprintf("%s/mode%d", hostileDevNames[dev], mode), func(t *testing.T) {
				c := hostileCase{dev: dev, mode: mode, ctxTimeout: time.Second, raw: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")}
				v := runHostileCase(t, c)
				known := hostileKnown[dev]
				fired := false
				for _, s := range v.violations {
					if known != "" && strings.HasPrefix(s, known) {
						fired = true
						continue
					}
					t.Errorf("%s", s)
				}
				if known != "" && !fired && mode != modeTLSUntrusted && mode != modeSchemeSwap {
					t.Errorf("known hit %q no longer fires for %s: remove it from hostileKnown", known, hostileDevNames[dev])
				}
				if dev == devNone && mode == modePlain || dev == devNone && mode == modeTLSTrusted {
					// Positive control: the oracle is not vacuous only if the client really did send
					// the bearer credential to the configured origin and the call succeeded.
					if len(v.originReqs) == 0 || v.originReqs[0].auth != "Bearer "+hostileToken {
						t.Errorf("positive control: client did not send the bearer credential to the configured origin: %+v", v.originReqs)
					}
					if len(v.errs) != 0 {
						t.Errorf("positive control: well-formed replies produced errors: %v", v.errs)
					}
				}
			})
		}
	}
}

func TestHostileHardenedClientHasTimeout(t *testing.T) {
	hc := apiclient.NewHardenedHTTPClient()
	if hc.Timeout <= 0 || hc.Timeout > 5*time.Minute {
		t.Fatalf("hardened client Timeout = %v: a stalled server must be cut off in bounded time", hc.Timeout)
	}
	if hc.CheckRedirect == nil {
		t.Fatalf("hardened client has no CheckRedirect")
	}
	if hc.Jar != nil {
		t.Fatalf("hardened client carries a cookie jar")
	}
}

// ---------- red proofs: planted clients the oracle must catch ----------

func plantedClient(client *http.Client) hostileBuilder {
	return func(serverURL, token string) (*apiclientT, error) {
		return apiclient.NewClientWithResponses(serverURL, apiclient.WithHTTPClient(client),
			apiclient.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
				req.Header.Set("Authorization", "Bearer "+token)
				return nil
			}))
	}
}

type ctxIgnoringTransport struct{ d time.Duration }

func (c ctxIgnoringTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	time.Sleep(c.d)
	return http.DefaultTransport.RoundTrip(req.Clone(context.Background()))
}

type leakyTransport struct{}

func (leakyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("request failed (sent %s): %w", req.Header.Get("Authorization"), err)
	}
	return resp, nil
}

func TestHostileRedProofs(t *testing.T) {
	redirectKeepsHeader := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// The planted defect: follow the redirect and carry the header across hosts.
		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
		return nil
	}}
	jar, _ := cookiejar.New(nil)
	cases := []struct {
		name   string
		c      hostileCase
		expect string // violation prefix that must fire
		green  bool   // also require the real client to be clean for the same case
	}{
		{"redirect-follow-header-intact", hostileCase{dev: devRedirectOther, mode: modePlain, build: plantedClient(redirectKeepsHeader)}, "credential: request reached the other host", true},
		{"redirect-follow-tls-to-http", hostileCase{dev: devRedirectHTTP, mode: modeTLSTrusted, build: plantedClient(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, CheckRedirect: redirectKeepsHeader.CheckRedirect})}, "credential: request reached the other host", false},
		{"redirect-same-host-followed", hostileCase{dev: devRedirectSame, mode: modePlain, build: plantedClient(&http.Client{})}, "credential: the client followed a same-host redirect", true},
		{"redirect-loop-followed", hostileCase{dev: devRedirectLoop, mode: modePlain, build: plantedClient(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }})}, "credential: origin got", true},
		{"no-limit-gzip-bomb", hostileCase{dev: devGzipBomb, mode: modePlain, build: plantedClient(&http.Client{})}, "alloc", true},
		{"no-read-limit", hostileCase{dev: devHuge, mode: modePlain, build: plantedClient(&http.Client{})}, "read-limit", true},
		{"cookie-jar", hostileCase{dev: devSetCookie, mode: modePlain, build: plantedClient(&http.Client{Jar: jar})}, "credential: origin saw a Cookie", true},
		{"token-in-error", hostileCase{dev: devEarlyClose, mode: modePlain, build: plantedClient(&http.Client{Transport: leakyTransport{}})}, "canary: bearer token", true},
		{"ignores-deadline", hostileCase{dev: devNone, mode: modePlain, build: plantedClient(&http.Client{Transport: ctxIgnoringTransport{d: 2500 * time.Millisecond}})}, "timeout", true},
		{"tls-not-verified", hostileCase{dev: devNone, mode: modeTLSUntrusted, build: plantedClient(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}})}, "credential: ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.c.ctxTimeout = 500 * time.Millisecond
			red := runHostileCase(t, tc.c)
			if !red.has(tc.expect) {
				t.Fatalf("RED not caught: planted client %q produced violations %q, want one starting %q", tc.name, red.violations, tc.expect)
			}
			if tc.green {
				g := tc.c
				g.build = nil
				gv := runHostileCase(t, g)
				if len(gv.violations) != 0 {
					t.Fatalf("GREEN failed: the real client violates the oracle on the same case: %q", gv.violations)
				}
			}
		})
	}
}

// ---------- fuzz target ----------

// FuzzCLIHostileDeviation chooses the deviation from the first bytes of the input:
//
//	b0 deviation  b1 TLS/scheme mode  b2 redirect status variant  b3.. raw wire bytes
func FuzzCLIHostileDeviation(f *testing.F) {
	for dev := devNone; dev < devCount; dev++ {
		f.Add([]byte{byte(dev), 0, 1})
		f.Add([]byte{byte(dev), 1, 4})
	}
	f.Add(append([]byte{byte(devRawWire), 0, 0}, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n"...))
	f.Add(append([]byte{byte(devRawWire), 0, 0}, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"...))
	f.Add(append([]byte{byte(devRawWire), 1, 0}, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/x\r\n\r\n"...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 3 {
			return
		}
		c := hostileCase{dev: hostileDev(data[0]) % devCount, mode: int(data[1]) % modeCount, status: int(data[2]),
			raw: data[3:], ctxTimeout: 300 * time.Millisecond}
		if c.dev == devSlowDrip || c.dev == devEndless || c.dev == devHuge {
			c.mode = modePlain // keep each iteration short
		}
		v := runHostileCase(t, c)
		for _, s := range v.violations {
			if k := hostileKnown[c.dev]; k != "" && strings.HasPrefix(s, k) {
				continue
			}
			t.Errorf("dev=%s mode=%d: %s", hostileDevNames[c.dev], c.mode, s)
		}
	})
}
