package apiclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// answer is one scripted server reply.
type answer struct {
	status     int
	retryAfter string
	body       string
}

// scriptedServer replies with the answers in order, then 200 forever, and records every
// request body so a test can see that a retry carried the same payload.
func scriptedServer(t *testing.T, answers ...answer) (*httptest.Server, *atomic.Int32, *[]string) {
	t.Helper()
	var n atomic.Int32
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		i := int(n.Add(1)) - 1
		if i >= len(answers) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		a := answers[i]
		if a.retryAfter != "" {
			w.Header().Set("Retry-After", a.retryAfter)
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(srv.Close)
	return srv, &n, &bodies
}

// fakeWaits replaces the sleep, jitter and stderr of this package for one test: sleeps are
// recorded, not slept; jitter adds nothing; the stderr line goes to the returned buffer.
func fakeWaits(t *testing.T) (waits *[]time.Duration, stderr *bytes.Buffer) {
	t.Helper()
	oldSleep, oldJitter, oldOut := retrySleep, retryJitter, retryOut
	var got []time.Duration
	buf := &bytes.Buffer{}
	retrySleep = func(_ context.Context, d time.Duration) error { got = append(got, d); return nil }
	retryJitter = func(d time.Duration) time.Duration { return d }
	retryOut = buf
	t.Cleanup(func() { retrySleep, retryJitter, retryOut = oldSleep, oldJitter, oldOut })
	return &got, buf
}

func do(t *testing.T, method, url, body string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := NewHardenedHTTPClient().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestRetry429WaitsRetryAfterAndReplaysBody(t *testing.T) {
	srv, n, bodies := scriptedServer(t, answer{status: 429, retryAfter: "2"})
	waits, stderr := fakeWaits(t)
	resp, _ := do(t, http.MethodPost, srv.URL+"/api/v1/secrets", `{"name":"a"}`)
	if resp.StatusCode != 200 || n.Load() != 2 {
		t.Fatalf("status %d after %d requests, want 200 after 2", resp.StatusCode, n.Load())
	}
	if len(*waits) != 1 || (*waits)[0] != 2*time.Second {
		t.Fatalf("waits %v, want [2s] (Retry-After is the wait)", *waits)
	}
	if got := *bodies; len(got) != 2 || got[0] != `{"name":"a"}` || got[1] != got[0] {
		t.Fatalf("request bodies %q: the retry must carry the same payload", got)
	}
	if !strings.Contains(stderr.String(), "waiting 2s before retry 1 of 3") || !strings.Contains(stderr.String(), NoRetryEnv) {
		t.Fatalf("stderr line %q must say it waits, how long, and how to switch off", stderr.String())
	}
}

func TestRetryAfterHTTPDate(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	old := retryNow
	retryNow = func() time.Time { return now }
	t.Cleanup(func() { retryNow = old })
	srv, _, _ := scriptedServer(t, answer{status: 429, retryAfter: now.Add(7 * time.Second).Format(http.TimeFormat)})
	waits, _ := fakeWaits(t)
	if resp, _ := do(t, http.MethodGet, srv.URL+"/api/v1/secrets", ""); resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if len(*waits) != 1 || (*waits)[0] != 7*time.Second {
		t.Fatalf("waits %v, want [7s] from the HTTP date", *waits)
	}
}

func TestRetryWithoutHeaderOrZeroNeverBusyLoops(t *testing.T) {
	for _, ra := range []string{"", "0", "garbage", "-5"} {
		t.Run("429 Retry-After="+ra, func(t *testing.T) {
			srv, _, _ := scriptedServer(t, answer{status: 429, retryAfter: ra})
			waits, _ := fakeWaits(t)
			do(t, http.MethodGet, srv.URL+"/api/v1/secrets", "")
			if len(*waits) != 1 || (*waits)[0] < time.Second {
				t.Fatalf("waits %v, want one wait of at least 1s", *waits)
			}
		})
	}
}

func TestRetryStopsAfterFixedNumberAndKeepsLastAnswer(t *testing.T) {
	srv, n, _ := scriptedServer(t,
		answer{429, "1", `{"error":"rate_limited"}`}, answer{429, "1", ""}, answer{429, "1", ""}, answer{429, "1", `{"error":"last"}`})
	waits, _ := fakeWaits(t)
	resp, body := do(t, http.MethodGet, srv.URL+"/api/v1/secrets", "")
	if resp.StatusCode != 429 || n.Load() != 4 || len(*waits) != 3 {
		t.Fatalf("status %d, %d requests, %d waits; want 429 after 4 requests and 3 waits", resp.StatusCode, n.Load(), len(*waits))
	}
	if !strings.Contains(body, "last") {
		t.Fatalf("final body %q: the last answer must reach the caller unchanged (exit codes depend on it)", body)
	}
}

func TestRetryRefusesToWaitLongerThanTheBounds(t *testing.T) {
	t.Run("one wait over the limit", func(t *testing.T) {
		srv, n, _ := scriptedServer(t, answer{status: 429, retryAfter: "3600"})
		waits, stderr := fakeWaits(t)
		resp, _ := do(t, http.MethodGet, srv.URL+"/api/v1/secrets", "")
		if resp.StatusCode != 429 || n.Load() != 1 || len(*waits) != 0 {
			t.Fatalf("status %d, %d requests, waits %v; want 429, 1 request, no wait", resp.StatusCode, n.Load(), *waits)
		}
		if !strings.Contains(stderr.String(), "not waiting that long") {
			t.Fatalf("stderr %q must say why it gave up", stderr.String())
		}
	})
	t.Run("total over the limit", func(t *testing.T) {
		srv, n, _ := scriptedServer(t, answer{429, "18", ""}, answer{429, "18", ""}, answer{429, "18", ""})
		waits, _ := fakeWaits(t)
		resp, _ := do(t, http.MethodGet, srv.URL+"/api/v1/secrets", "")
		if resp.StatusCode != 429 || n.Load() != 2 || len(*waits) != 1 {
			t.Fatalf("status %d, %d requests, waits %v; want to stop when 18s+18s would pass %s", resp.StatusCode, n.Load(), *waits, retryMaxTotal)
		}
	})
}

func TestRetryJitterOnlyAdds(t *testing.T) {
	for range 200 {
		d := 5 * time.Second
		if got := retryJitter(d); got < d || got > d+d/4 {
			t.Fatalf("jitter(%s) = %s, want between d and 1.25d", d, got)
		}
	}
}

// A server asking for a wait inside the bounds must never be refused because of the jitter
// added on top of it.
func TestRetryJitterNeverPushesAnAllowedWaitOverTheBound(t *testing.T) {
	srv, n, _ := scriptedServer(t, answer{status: 429, retryAfter: "19"})
	waits, stderr := fakeWaits(t)
	retryJitter = func(d time.Duration) time.Duration { return d + d/4 } // the largest jitter; fakeWaits restores it
	resp, _ := do(t, http.MethodGet, srv.URL+"/api/v1/secrets", "")
	if resp.StatusCode != 200 || n.Load() != 2 || len(*waits) != 1 || (*waits)[0] > retryMaxWait {
		t.Fatalf("status %d, %d requests, waits %v; want a retry with a wait of at most %s", resp.StatusCode, n.Load(), *waits, retryMaxWait)
	}
	if strings.Contains(stderr.String(), "not waiting that long") {
		t.Fatalf("stderr %q: a 19s request is within the bounds", stderr.String())
	}
}

const (
	auditBody   = `{"success":false,"code":503,"error":"audit_unavailable","message":"x"}`
	partialBody = `{"success":false,"code":503,"error":"MutationPartiallyApplied","message":"x","details":{"retry_safe":false}}`
	storageBody = `{"success":false,"code":503,"error":"storage_unavailable","message":"storage temporarily unavailable, please retry"}`
	authzBody   = `{"error":"ServiceUnavailable","message":"authorization temporarily unavailable, please retry","code":503}`
	authnBody   = `{"error":"ServiceUnavailable","message":"authentication temporarily unavailable, please retry","code":503}`
	busyBody    = `{"error":"ServiceUnavailable","message":"The service is temporarily busy. Please retry shortly.","code":503}`
	// overloadBody is the admission refusal byte for byte (server/middleware admissionRefusedBody,
	// which the CLI module cannot import): written before any handler runs.
	overloadBody = `{"success":false,"error":"Overloaded","message":"The service is temporarily busy. Please retry shortly.","code":503}` + "\n"
)

// TestRetry503OnlyWhenNothingWasDone is the case matrix of the brief: which 503 is repeated,
// per kind of request.
func TestRetry503OnlyWhenNothingWasDone(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		retryAfter string
		body       string
		retried    bool
	}{
		{"GET plain 503 with Retry-After", "GET", "1", "", true},
		{"GET audit_unavailable", "GET", "1", auditBody, true},
		{"GET partly applied is never repeated", "GET", "1", partialBody, false},
		{"GET 503 without Retry-After", "GET", "", storageBody, false},
		{"GET storage_unavailable", "GET", "1", storageBody, true},
		// COMMIT-OUTCOME-503-1: the server answers storage_unavailable with this same text when
		// a commit's outcome is unknown, so the change may have landed; never replay a mutation.
		{"POST storage_unavailable (commit outcome may be unknown)", "POST", "1", storageBody, false},
		{"DELETE storage_unavailable (commit outcome may be unknown)", "DELETE", "1", storageBody, false},
		{"PUT storage_unavailable (commit outcome may be unknown)", "PUT", "1", storageBody, false},
		{"PATCH storage_unavailable (commit outcome may be unknown)", "PATCH", "1", storageBody, false},
		{"POST authorization lookup failed", "POST", "1", authzBody, true},
		{"PUT authentication lookup failed", "PUT", "1", authnBody, true},
		// ADR-142: the admission limiter refuses before any handler runs, so a replay is safe.
		{"GET Overloaded", "GET", "1", overloadBody, true},
		{"POST Overloaded", "POST", "1", overloadBody, true},
		{"PUT Overloaded", "PUT", "1", overloadBody, true},
		{"PATCH Overloaded", "PATCH", "1", overloadBody, true},
		{"DELETE Overloaded", "DELETE", "1", overloadBody, true},
		{"POST Overloaded without Retry-After", "POST", "", overloadBody, false},
		{"POST audit_unavailable", "POST", "1", auditBody, false},
		{"POST partly applied", "POST", "1", partialBody, false},
		{"POST sqlite write gate busy", "POST", "1", busyBody, false},
		{"POST unknown 503 body", "POST", "1", "upstream unavailable", false},
		{"POST empty 503 body", "POST", "1", "", false},
		{"PATCH storage_unavailable without Retry-After", "PATCH", "", storageBody, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, n, _ := scriptedServer(t, answer{503, tc.retryAfter, tc.body})
			fakeWaits(t)
			resp, body := do(t, tc.method, srv.URL+"/api/v1/secrets/7", `{"a":1}`)
			want := int32(1)
			wantStatus := 503
			if tc.retried {
				want, wantStatus = 2, 200
			}
			if n.Load() != want || resp.StatusCode != wantStatus {
				t.Fatalf("%d requests, status %d; want %d, %d", n.Load(), resp.StatusCode, want, wantStatus)
			}
			if !tc.retried && body != tc.body {
				t.Fatalf("a refused retry must leave the 503 body intact: got %q want %q", body, tc.body)
			}
		})
	}
}

func TestRetry429IsRepeatedForEveryMethod(t *testing.T) {
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		t.Run(m, func(t *testing.T) {
			srv, n, _ := scriptedServer(t, answer{status: 429, retryAfter: "1"})
			fakeWaits(t)
			if resp, _ := do(t, m, srv.URL+"/api/v1/secrets/7", `{"a":1}`); resp.StatusCode != 200 || n.Load() != 2 {
				t.Fatalf("status %d after %d requests, want 200 after 2", resp.StatusCode, n.Load())
			}
		})
	}
}

// TestRetryNeverRepeatsCredentialCalls: login, MFA, password and the other credential calls
// are sent once, whatever the answer says.
func TestRetryNeverRepeatsCredentialCalls(t *testing.T) {
	paths := []struct{ method, path string }{
		{"POST", "/api/v1/auth/login"},
		{"POST", "/auth/login"},
		{"POST", "/auth/refresh"},
		{"POST", "/auth/mfa/verify"},
		{"POST", "/api/v1/auth/mfa/activate"},
		{"POST", "/api/v1/auth/mfa/stepup"},
		{"GET", "/api/v1/auth/mfa/recovery-codes"},
		{"POST", "/api/v1/auth/mfa/recovery-codes/regenerate"},
		{"POST", "/api/v1/auth/change-password"},
		{"POST", "/auth/password-reset"},
		{"POST", "/auth/setup/consume"},
		{"GET", "/auth/setup/sometoken"},
		{"POST", "/api/v1/users/5/require-password-reset"},
		{"POST", "/api/v1/users/5/reissue-one-time-password"},
		{"POST", "/api/v1/mfa-reset-requests/5/approve"},
		{"POST", "/api/v1/auth/webauthn/login/finish"},
		{"POST", "/api/v1/auth/tokens"},
		{"DELETE", "/api/v1/auth/sessions/5"},
		{"POST", "/api/v1/auth/end-impersonation"},
	}
	for _, status := range []int{429, 503} {
		for _, p := range paths {
			t.Run(strconv.Itoa(status)+" "+p.method+" "+p.path, func(t *testing.T) {
				body := storageBody
				if status == 503 {
					body = overloadBody // the one 503 a mutation may repeat must still not repeat a credential call
				}
				srv, n, _ := scriptedServer(t, answer{status, "1", body})
				waits, _ := fakeWaits(t)
				resp, _ := do(t, p.method, srv.URL+p.path, `{"x":1}`)
				if n.Load() != 1 || resp.StatusCode != status || len(*waits) != 0 {
					t.Fatalf("%d requests, status %d, waits %v; a credential call must be sent exactly once", n.Load(), resp.StatusCode, *waits)
				}
			})
		}
	}
}

// TestRetryStillRepeatsReadsUnderAuth: GET of the session and token lists is not a credential
// submission and is repeated.
func TestRetryStillRepeatsReadsUnderAuth(t *testing.T) {
	srv, n, _ := scriptedServer(t, answer{status: 429, retryAfter: "1"})
	fakeWaits(t)
	if resp, _ := do(t, "GET", srv.URL+"/api/v1/auth/sessions", ""); resp.StatusCode != 200 || n.Load() != 2 {
		t.Fatalf("status %d after %d requests, want 200 after 2", resp.StatusCode, n.Load())
	}
}

func TestRetrySwitchOff(t *testing.T) {
	for _, v := range []string{"1", "true", "yes"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv(NoRetryEnv, v)
			srv, n, _ := scriptedServer(t, answer{status: 429, retryAfter: "1"})
			waits, stderr := fakeWaits(t)
			resp, _ := do(t, "GET", srv.URL+"/api/v1/secrets", "")
			if resp.StatusCode != 429 || n.Load() != 1 || len(*waits) != 0 || stderr.Len() != 0 {
				t.Fatalf("status %d, %d requests, waits %v, stderr %q; %s=%s must mean one plain request", resp.StatusCode, n.Load(), *waits, stderr, NoRetryEnv, v)
			}
		})
	}
	for _, v := range []string{"", "0", "false"} {
		t.Run("off-switch value "+strconv.Quote(v), func(t *testing.T) {
			t.Setenv(NoRetryEnv, v)
			if retryDisabled() {
				t.Fatalf("%s=%q must leave retry on", NoRetryEnv, v)
			}
		})
	}
}

func TestRetrySkipsBodyThatCannotBeReplayed(t *testing.T) {
	srv, n, _ := scriptedServer(t, answer{status: 429, retryAfter: "1"})
	fakeWaits(t)
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/secrets", io.NopCloser(strings.NewReader("stream")))
	resp, err := NewHardenedHTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 429 || n.Load() != 1 {
		t.Fatalf("status %d after %d requests: a body that cannot be sent again must not be retried", resp.StatusCode, n.Load())
	}
}

// TestRetryWaitEndsWithTheContext: the real sleep returns the moment the request's context
// ends (what Ctrl-C and the client timeout do), not when the Retry-After runs out.
func TestRetryWaitEndsWithTheContext(t *testing.T) {
	srv, _, _ := scriptedServer(t, answer{status: 429, retryAfter: "15"})
	oldOut := retryOut
	retryOut = io.Discard
	t.Cleanup(func() { retryOut = oldOut })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/v1/secrets", nil)
	start := time.Now()
	resp, err := NewHardenedHTTPClient().Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v, want context canceled", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s: the wait must end at once when the context ends", took)
	}
}

// TestRetryNeverTouchesStdout: the only output of retry.go is retryOut, which is os.Stderr in
// production. It checks the source, since another test may have swapped os.Stderr by now.
func TestRetryNeverTouchesStdout(t *testing.T) {
	src, err := os.ReadFile("retry.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"os.Stdout", "fmt.Print", "println(", "log."} {
		if bytes.Contains(src, []byte(banned)) {
			t.Errorf("retry.go uses %q: the waiting line must go only to retryOut (stderr)", banned)
		}
	}
	if !bytes.Contains(src, []byte("var retryOut io.Writer = os.Stderr")) {
		t.Error("retryOut must default to os.Stderr")
	}
}
