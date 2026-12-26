package controller

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
	crzap "sigs.k8s.io/controller-runtime/pkg/log/zap"

	secretsv1alpha1 "github.com/keyorixhq/keyorix/operator/api/v1alpha1"
	"github.com/keyorixhq/keyorix/operator/internal/keyorix"
)

// K8S-4 "delivery never logs values" (EVIDENCE-TESTS-2).
//
// Claim: while the operator delivers Keyorix values into a target Secret, no value it
// fetched (and no bearer token it used) ever reaches an operator log line, a Kubernetes
// Event message, the error Reconcile returns (controller-runtime logs that error itself),
// or the CR's .status, on success and on every error path.
//
// FuzzReconcileAuthzBoundary and friends already scan status, Events and the returned
// error for a canary, and say in their doc comment that operator logs are NOT covered.
// This test closes that gap: it injects a recording logr.Logger through the reconcile
// context (the reconciler reads it with log.FromContext) at verbosity 10, so V(1) lines
// are recorded too, and scans the lot for the canary in plain text, in five base64
// shapes, in hex and as a gzip stream (see leakNeedles), and inside any base64 or hex
// blob that decodes (optionally through gzip) to text carrying the canary (see findLeaks).
//
// Paths driven, each as its own subtest:
//   - success;
//   - fetch errors: plain, 401, 403, timeout, a 404-with-reason (upstream gone) whose
//     wipe AND whose circuit-breaker List fail;
//   - the real keyorix HTTP client against a hostile server returning malformed 200
//     bodies (truncated, wrong type, missing data.value, not JSON) and error statuses
//     whose bodies echo the value;
//   - apply errors: create fails, update fails (live Secret holds the old value, the
//     rotated one is in memory), refusal to overwrite an unmanaged Secret;
//   - clear-on-suspend update fails; orphan wipe after a retarget fails;
//   - the 429 back-off path of the real client (keyorix/backoff.go): 429 answers whose
//     body and headers echo the value, retried to success and retried to exhaustion.
//
// Every error case also asserts the log line that the path is expected to emit, so a
// logger that is not wired (or a path that never ran) cannot make the scan pass vacuously.
//
// What this does NOT verify: log lines of controller-runtime itself outside Reconcile
// (the workqueue "Reconciler error" line is covered only through the returned error it
// prints); value shapes other than the ones in leakNeedles and the decode pass (a value
// hashed, encrypted, split across fields or compressed with another algorithm). The 429
// cases use Retry-After: 0 (the client floors it at 100 ms) so the real back-off runs
// without real seconds of waiting; a Retry-After the client cannot parse would take the
// exponential 500 ms+ waits and is not driven.

const (
	leakValue   = "KXLEAKCANARYVALUE0a1b2c3d4e5f"
	leakRotated = "KXLEAKCANARYROTATED6a7b8c9d0e1f"
	leakToken   = "KXLEAKCANARYTOKEN5f4e3d2c1b0a"
	leakLive    = "KXLEAKCANARYPREEXISTING9z8y7x"

	leakRefDB  = "app/production/db-password"
	leakRefAPI = "app/production/api-key"
)

// leakNeedles lists, per canary, every textual shape a leak could take: the plain value,
// padded and raw base64 in the std and URL alphabets, and the base64 "core" of the value
// at each of the three byte alignments (a value embedded in a larger base64-encoded blob,
// e.g. a dumped JSON object, is not at offset 0). Cores drop the characters that depend
// on neighbouring bytes.
func leakNeedles(v string) map[string]string {
	b := []byte(v)
	out := map[string]string{
		"plain":          v,
		"base64-std":     base64.StdEncoding.EncodeToString(b),
		"base64-url":     base64.URLEncoding.EncodeToString(b),
		"base64-raw-std": base64.RawStdEncoding.EncodeToString(b),
		"base64-raw-url": base64.RawURLEncoding.EncodeToString(b),
	}
	lead := []int{0, 2, 3}
	for k := range 3 {
		shifted := append(make([]byte, k), b...)
		for name, enc := range map[string]*base64.Encoding{"std": base64.RawStdEncoding, "url": base64.RawURLEncoding} {
			s := enc.EncodeToString(shifted)
			out[fmt.Sprintf("base64-core-%s-offset%d", name, k)] = s[lead[k] : len(s)-2]
		}
	}
	// Hex is byte-aligned, so no offset variants are needed. A gzip stream of the value
	// alone is deterministic and is matched as the stream itself in each text encoding;
	// a stream of a larger blob is caught by the decode pass in findLeaks instead.
	out["hex-lower"] = hex.EncodeToString(b)
	out["hex-upper"] = strings.ToUpper(hex.EncodeToString(b))
	z := gzipBytes(b)
	out["gzip-hex-lower"] = hex.EncodeToString(z)
	out["gzip-hex-upper"] = strings.ToUpper(hex.EncodeToString(z))
	out["gzip-base64-std"] = base64.StdEncoding.EncodeToString(z)
	out["gzip-base64-url"] = base64.URLEncoding.EncodeToString(z)
	out["gzip-base64-raw-std"] = base64.RawStdEncoding.EncodeToString(z)
	out["gzip-base64-raw-url"] = base64.RawURLEncoding.EncodeToString(z)
	return out
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

var (
	base64RunRE = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}`)
	hexRunRE    = regexp.MustCompile(`(?:[0-9a-fA-F]{2}){8,}`)
)

// decodedViews returns, for every base64 or hex run in text that decodes, the decoded
// bytes and, when those are a gzip stream, the inflated bytes. It lets findLeaks see a
// value that was compressed together with other data and then text-encoded, which no
// fixed needle can match.
func decodedViews(text string) []string {
	var views []string
	add := func(b []byte) {
		views = append(views, string(b))
		if len(b) > 2 && b[0] == 0x1f && b[1] == 0x8b {
			if r, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
				if plain, err := io.ReadAll(io.LimitReader(r, 1<<20)); err == nil {
					views = append(views, string(plain))
				}
			}
		}
	}
	for _, run := range base64RunRE.FindAllString(text, -1) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(run); err == nil {
				add(b)
			}
		}
	}
	for _, run := range hexRunRE.FindAllString(text, -1) {
		if b, err := hex.DecodeString(run); err == nil {
			add(b)
		}
	}
	return views
}

// leakCanaries are the values no output channel may carry.
var leakCanaries = map[string]string{
	"fetched value":        leakValue,
	"rotated value":        leakRotated,
	"bearer token":         leakToken,
	"pre-existing content": leakLive,
}

// findLeaks returns one line per (canary, shape) found in text, labelled with channel.
func findLeaks(channel, text string) []string {
	var hits []string
	for what, v := range leakCanaries {
		for shape, needle := range leakNeedles(v) {
			if strings.Contains(text, needle) {
				hits = append(hits, fmt.Sprintf("%s: %s appears as %s", channel, what, shape))
			}
		}
	}
	for _, view := range decodedViews(text) {
		for what, v := range leakCanaries {
			if strings.Contains(view, v) {
				hits = append(hits, fmt.Sprintf("%s: %s appears inside a decoded base64/hex (or gzip) blob", channel, what))
			}
		}
	}
	return hits
}

// TestLeakScanner_FindsEveryShape proves the scanner is not vacuous: each shape it claims
// to detect is detected, inside surrounding text, and innocuous text is not flagged.
func TestLeakScanner_FindsEveryShape(t *testing.T) {
	for shape, needle := range leakNeedles(leakValue) {
		hits := findLeaks("probe", "before "+needle+" after")
		require.NotEmpty(t, hits, "shape %s must be detected", shape)
	}
	// A value embedded at an odd offset in a base64-encoded JSON dump.
	for _, dump := range []string{
		`{"v":"` + leakValue + `"}`,
		`x` + leakValue,
		`xy` + leakValue + `!`,
	} {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			require.NotEmpty(t, findLeaks("probe", "blob="+enc.EncodeToString([]byte(dump))), "base64 of %q must be detected", dump)
			// The same dump compressed first, then text-encoded: only the decode pass sees it.
			require.NotEmpty(t, findLeaks("probe", "blob="+enc.EncodeToString(gzipBytes([]byte(dump)))), "base64 of gzip of %q must be detected", dump)
		}
		require.NotEmpty(t, findLeaks("probe", "blob="+hex.EncodeToString([]byte(dump))), "hex of %q must be detected", dump)
		require.NotEmpty(t, findLeaks("probe", "blob="+strings.ToUpper(hex.EncodeToString([]byte(dump)))), "upper hex of %q must be detected", dump)
		require.NotEmpty(t, findLeaks("probe", "blob="+hex.EncodeToString(gzipBytes([]byte(dump)))), "hex of gzip of %q must be detected", dump)
	}
	// A canary-free blob, compressed or not, is not flagged.
	clean := []byte(`{"name":"db-creds","namespace":"app","attempt":2,"wait":"100ms"}`)
	require.Empty(t, findLeaks("probe", "a="+base64.StdEncoding.EncodeToString(clean)+" b="+hex.EncodeToString(gzipBytes(clean))))
	require.Empty(t, findLeaks("probe", `failed to apply target Secret {"error":"boom","name":"db-creds"}`))
}

// TestLogSink_RendersBytesLikeProduction pins the sink to the production encoder: a
// []byte value (the type of Secret.Data and FetchValue results) must come out in a
// shape the scanner detects. A sink that prints []byte as decimal numbers (funcr) fails.
func TestLogSink_RendersBytesLikeProduction(t *testing.T) {
	sink := &logSink{}
	log := sink.logger()
	log.V(1).Info("probe map", "data", map[string][]byte{"k": []byte(leakValue)})
	log.V(1).Info("probe bytes", "value", []byte(leakValue))
	log.V(1).Info("probe gzip", "blob", gzipBytes([]byte(`{"v":"`+leakValue+`"}`)))
	log.V(1).Info("probe hex", "blob", hex.EncodeToString([]byte(leakValue)))
	// A whole *corev1.Secret is deliberately not probed: the production encoder
	// (KubeAwareEncoder) reduces Kubernetes objects to name and namespace.
	for _, line := range []string{"probe map", "probe bytes", "probe gzip", "probe hex"} {
		var found string
		for _, l := range sink.lines {
			if strings.Contains(l, line) {
				found = l
			}
		}
		require.NotEmpty(t, found, "sink must record V(1) line %q", line)
		require.NotEmpty(t, findLeaks("probe", found), "the sink must render %q so the scanner sees the value", line)
	}
}

// logSink records every line a logr.Logger emits, error lines and V(1..10) included.
type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, strings.TrimSpace(string(p)))
	return len(p), nil
}

// logger uses the production encoder (cmd/main.go: controller-runtime zap, JSON), so
// values render exactly as in a real operator log ([]byte as base64). funcr prints a
// []byte as decimal numbers, which no scanner shape matches.
func (s *logSink) logger() logr.Logger {
	return crzap.New(crzap.WriteTo(s), crzap.Level(zapcore.Level(-10)))
}

func (s *logSink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// scriptFetcher answers each ref from a script: a value, or an error.
type scriptFetcher struct {
	out map[string]scriptResult
}

type scriptResult struct {
	val string
	err error
}

func (f *scriptFetcher) FetchValue(_ context.Context, ref string) ([]byte, error) {
	r, ok := f.out[ref]
	if !ok {
		return nil, errors.New("not found")
	}
	if r.err != nil {
		return nil, r.err
	}
	return []byte(r.val), nil
}

// swapFetcher lets one reconciler see a healthy upstream first and a scripted one after.
type swapFetcher struct{ cur valueFetcher }

func (s *swapFetcher) FetchValue(ctx context.Context, ref string) ([]byte, error) {
	return s.cur.FetchValue(ctx, ref)
}

func healthyScript(v string) *scriptFetcher {
	return &scriptFetcher{out: map[string]scriptResult{leakRefDB: {val: v}, leakRefAPI: {val: v}}}
}

// faultSet selects which Secret/KeyorixSecretList operations fail once armed.
type faultSet struct{ create, update, del, list bool }

func (f faultSet) funcs(armed *atomic.Bool) interceptor.Funcs {
	boom := errors.New("injected apiserver failure")
	isSecret := func(o client.Object) bool { _, ok := o.(*corev1.Secret); return ok }
	return interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if armed.Load() && f.create && isSecret(obj) {
				return boom
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if armed.Load() && f.update && isSecret(obj) {
				return boom
			}
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if armed.Load() && f.del && isSecret(obj) {
				return boom
			}
			return c.Delete(ctx, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*secretsv1alpha1.KeyorixSecretList); ok && armed.Load() && f.list {
				return boom
			}
			return c.List(ctx, list, opts...)
		},
	}
}

func leakTokenSecret() *corev1.Secret {
	s := tokenSecret()
	s.Data = map[string][]byte{"token": []byte(leakToken)}
	return s
}

type deliveryLogCase struct {
	name string
	// prime runs one healthy reconcile first so a live target Secret (holding leakValue)
	// exists; the measured reconcile then runs against after.
	prime bool
	extra []client.Object
	// spec edits the CR between the priming and the measured reconcile.
	spec  func(*secretsv1alpha1.KeyorixSecret)
	after *scriptFetcher
	// handler, when set, serves the measured reconcile through the real keyorix client.
	handler http.HandlerFunc
	faults  faultSet
	wantErr bool
	// wantLog are substrings the measured reconcile must have logged.
	wantLog []string
}

func jsonBody(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// rateLimitedThen answers the first failFirst requests for each ref with a 429 whose body
// and headers echo the value and the bearer token (a hostile or buggy server), then hands
// over to final. failFirst < 0 never hands over. Retry-After: 0 makes the real client
// wait its 100 ms floor per retry instead of seconds.
func rateLimitedThen(failFirst int, final http.HandlerFunc) http.HandlerFunc {
	var mu sync.Mutex
	seen := map[string]int{}
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Query().Get("ref")]++
		n := seen[r.URL.Query().Get("ref")]
		mu.Unlock()
		if failFirst < 0 || n <= failFirst {
			w.Header().Set("Retry-After", "0")
			w.Header().Set("X-Echo", leakValue)
			jsonBody(http.StatusTooManyRequests, `{"error":"`+leakValue+`","token":"`+leakToken+`"}`)(w, r)
			return
		}
		final(w, r)
	}
}

const rateLimitedLog = "keyorix rate limited the request (HTTP 429); retrying"

func deliveryLogCases() []deliveryLogCase {
	wrap := func(sentinel error) error { return fmt.Errorf("upstream said no: %w", sentinel) }
	ok := scriptResult{val: leakValue}
	suspended := scriptResult{err: wrap(keyorix.ErrSecretSuspended)}
	assemble := []string{"failed to assemble secret data"}
	return []deliveryLogCase{
		{
			name:  "success",
			after: healthyScript(leakValue),
		},
		{
			name:    "fetch_plain_error_after_value_in_memory",
			after:   &scriptFetcher{out: map[string]scriptResult{leakRefDB: ok, leakRefAPI: {err: errors.New("boom")}}},
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "fetch_unauthorized",
			after:   &scriptFetcher{out: map[string]scriptResult{leakRefDB: ok, leakRefAPI: {err: wrap(keyorix.ErrUnauthorized)}}},
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "fetch_forbidden",
			after:   &scriptFetcher{out: map[string]scriptResult{leakRefDB: ok, leakRefAPI: {err: wrap(keyorix.ErrAccessDenied)}}},
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "fetch_timeout",
			after:   &scriptFetcher{out: map[string]scriptResult{leakRefDB: ok, leakRefAPI: {err: wrap(keyorix.ErrTimeout)}}},
			wantErr: true, wantLog: assemble,
		},
		{
			// Upstream gone with prunePolicy Delete: the circuit breaker's List and the
			// wipe's Delete both fail, so both error lines are logged while the live
			// Secret still holds leakValue.
			name:   "fetch_gone_breaker_and_wipe_fail",
			prime:  true,
			after:  &scriptFetcher{out: map[string]scriptResult{leakRefDB: {err: wrap(keyorix.ErrSecretGone)}, leakRefAPI: {val: leakRotated}}},
			faults: faultSet{list: true, del: true}, wantErr: true,
			wantLog: append([]string{"failed to evaluate the mass-revocation circuit breaker", "failed to wipe target Secret after upstream access was confirmed cut off"}, assemble...),
		},
		{
			name:    "apply_create_fails",
			after:   healthyScript(leakValue),
			faults:  faultSet{create: true},
			wantErr: true, wantLog: []string{"failed to apply target Secret"},
		},
		{
			// The live Secret holds leakValue, the rotated value is only in memory.
			name:    "apply_update_fails_on_rotation",
			prime:   true,
			after:   healthyScript(leakRotated),
			faults:  faultSet{update: true},
			wantErr: true, wantLog: []string{"failed to apply target Secret"},
		},
		{
			name: "apply_refuses_unmanaged_secret",
			extra: []client.Object{&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "db-creds", Namespace: "app"},
				Data:       map[string][]byte{"DB_PASSWORD": []byte(leakLive)},
			}},
			after:   healthyScript(leakValue),
			wantErr: true, wantLog: []string{"failed to apply target Secret"},
		},
		{
			name:  "clear_on_suspend_update_fails",
			prime: true,
			spec: func(ks *secretsv1alpha1.KeyorixSecret) {
				ks.Spec.OnSuspend = secretsv1alpha1.OnSuspendClear
			},
			after:   &scriptFetcher{out: map[string]scriptResult{leakRefDB: suspended, leakRefAPI: suspended}},
			faults:  faultSet{update: true},
			wantErr: true, wantLog: []string{"failed to clear the target Secret"},
		},
		{
			// The new target syncs; wiping the Secret orphaned under the old name fails
			// while it still holds leakValue. Reconcile succeeds, the failure is logged.
			name:  "retarget_orphan_wipe_fails",
			prime: true,
			spec: func(ks *secretsv1alpha1.KeyorixSecret) {
				ks.Spec.Target.Name = "db-creds-v2"
			},
			after:   healthyScript(leakRotated),
			faults:  faultSet{del: true},
			wantLog: []string{"failed to wipe orphaned target Secret"},
		},
		// Malformed and hostile upstream answers through the real client. Every body echoes
		// the canary, as a buggy or malicious server could.
		{
			name:    "malformed_truncated_json",
			handler: jsonBody(200, `{"data":{"value":"`+leakValue),
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "malformed_missing_data_value",
			handler: jsonBody(200, `{"data":{"secret":{"name":"`+leakValue+`"}}}`),
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "malformed_wrong_type",
			handler: jsonBody(200, `{"data":{"value":{"nested":"`+leakValue+`"}}}`),
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "malformed_not_json",
			handler: jsonBody(200, `not json `+leakValue),
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "malformed_server_error_echoes_value",
			handler: jsonBody(500, `{"error":"`+leakValue+`"}`),
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "malformed_404_without_reason_echoes_value",
			handler: jsonBody(404, `{"error":"`+leakValue+`","details":{"reason":"`+leakValue+`"}}`),
			wantErr: true, wantLog: assemble,
		},
		{
			name:    "malformed_403_echoes_value",
			handler: jsonBody(403, `{"error":"`+leakValue+`"}`),
			wantErr: true, wantLog: assemble,
		},
		// The 429 back-off of the real client (keyorix/backoff.go) logs "attempt", "of" and
		// "wait" at V(1) for every retry. 429 answers echo the value and the token.
		{
			name:    "rate_limited_then_success",
			handler: rateLimitedThen(2, jsonBody(200, `{"data":{"value":"`+leakValue+`"}}`)),
			wantLog: []string{rateLimitedLog, `"attempt":2`},
		},
		{
			name:    "rate_limited_exhausted_echoes_value",
			handler: rateLimitedThen(-1, nil),
			wantErr: true, wantLog: append([]string{rateLimitedLog, `"attempt":4`}, assemble...),
		},
	}
}

func TestReconcile_DeliveryNeverLogsValues(t *testing.T) {
	for _, tc := range deliveryLogCases() {
		t.Run(tc.name, func(t *testing.T) {
			sink := &logSink{}
			ctx := ctrllog.IntoContext(context.Background(), sink.logger())
			rec := events.NewFakeRecorder(256)
			armed := &atomic.Bool{}

			s := testScheme(t)
			c := fake.NewClientBuilder().
				WithScheme(s).
				WithStatusSubresource(&secretsv1alpha1.KeyorixSecret{}).
				WithInterceptorFuncs(tc.faults.funcs(armed)).
				WithObjects(append([]client.Object{ksFixture(), leakTokenSecret()}, tc.extra...)...).
				Build()

			swap := &swapFetcher{cur: healthyScript(leakValue)}
			var seenToken string
			var hits atomic.Int32
			var srvURL string
			if tc.handler != nil {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					tc.handler(w, r)
				}))
				t.Cleanup(srv.Close)
				srvURL = srv.URL
			}
			r := &KeyorixSecretReconciler{
				Client:         c,
				Scheme:         s,
				AllowedServers: []string{"https://keyorix.internal"},
				hashKey:        []byte("test-fixture-hmac-key"),
				Recorder:       rec,
				newClient: func(_, token string) valueFetcher {
					seenToken = token
					if srvURL != "" {
						return keyorix.New(srvURL, token)
					}
					return swap
				},
			}
			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "db", Namespace: "app"}}

			if tc.prime {
				_, err := r.Reconcile(ctx, req)
				require.NoError(t, err, "priming reconcile")
				var sec corev1.Secret
				require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "db-creds", Namespace: "app"}, &sec))
				require.Equal(t, leakValue, string(sec.Data["DB_PASSWORD"]), "precondition: the live Secret holds the canary")
				if tc.spec != nil {
					var ks secretsv1alpha1.KeyorixSecret
					require.NoError(t, c.Get(ctx, req.NamespacedName, &ks))
					tc.spec(&ks)
					require.NoError(t, c.Update(ctx, &ks))
				}
				// The priming reconcile's log lines are scanned for leaks too; only the
				// measured reconcile's lines are held to wantLog.
				require.Empty(t, findLeaks("priming operator log", sink.text()), "a value or token leaked out of the priming reconcile")
				sink.mu.Lock()
				sink.lines = nil
				sink.mu.Unlock()
			}
			if tc.after != nil {
				swap.cur = tc.after
			}

			armed.Store(true)
			_, err := r.Reconcile(ctx, req)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, leakToken, seenToken, "the canary token must be the bearer actually used, or the scan proves nothing about it")
			if tc.handler != nil {
				require.Positive(t, hits.Load(), "the real client must have reached the hostile server")
			}

			logs := sink.text()
			for _, want := range tc.wantLog {
				require.Contains(t, logs, want, "the path under test must log this line (else the scan below is vacuous)")
			}

			var evs []string
			for drained := false; !drained; {
				select {
				case ev := <-rec.Events:
					evs = append(evs, ev)
				default:
					drained = true
				}
			}
			var ks secretsv1alpha1.KeyorixSecret
			require.NoError(t, c.Get(ctx, req.NamespacedName, &ks))
			status, mErr := json.Marshal(ks.Status)
			require.NoError(t, mErr)

			var leaks []string
			leaks = append(leaks, findLeaks("operator log", logs)...)
			leaks = append(leaks, findLeaks("event message", strings.Join(evs, "\n"))...)
			leaks = append(leaks, findLeaks(".status", string(status))...)
			if err != nil {
				leaks = append(leaks, findLeaks("returned error", err.Error())...)
			}
			require.Empty(t, leaks, "a value or token leaked out of the delivery path\nlog:\n%s\nevents: %v\nstatus: %s", logs, evs, status)
		})
	}
}
