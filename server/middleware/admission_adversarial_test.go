package middleware

// ADMISSION-TESTS-1: adversarial tests of the REST admission middleware.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

// admMetric reads one series of the process registry: a counter or gauge value,
// or 0 when the series does not exist yet.
func admMetric(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	next:
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			for k, v := range labels {
				if got[k] != v {
					continue next
				}
			}
			if len(got) != len(labels) {
				continue
			}
			if c := m.GetCounter(); c != nil {
				return c.GetValue()
			}
			return m.GetGauge().GetValue()
		}
	}
	return 0
}

// requireAllSlotsFree takes every one of cfg's max_in_flight slots and checks
// the next request would be refused: nothing leaked and nothing over-released.
func requireAllSlotsFree(t *testing.T, cfg *config.AdmissionConfig) {
	t.Helper()
	l := admission.For(cfg)
	var rels []func()
	for i := range cfg.MaxInFlight {
		rel, r := l.Admit(context.Background(), admission.HTTP, admission.Normal)
		require.Equal(t, admission.Admitted, r, "slot %d of %d leaked", i+1, cfg.MaxInFlight)
		rels = append(rels, rel)
	}
	_, r := l.Admit(context.Background(), admission.HTTP, admission.Normal)
	require.NotEqual(t, admission.Admitted, r, "more than max_in_flight slots: a release freed a slot it did not hold")
	for _, rel := range rels {
		rel()
	}
}

// TestAdmission_ClientDisconnectWhileQueued: a request whose client goes away
// while it waits for a slot stops waiting at once, runs no handler, is answered
// with the Overloaded refusal and counted once as {http, normal, timeout}, and
// takes no slot afterwards.
func TestAdmission_ClientDisconnectWhileQueued(t *testing.T) {
	cfg := &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWait: "5s", RetryAfterSeconds: 3}
	var ran atomic.Int32
	h := Admission(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ran.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	hold, r := admission.For(cfg).Admit(context.Background(), admission.HTTP, admission.Normal)
	require.Equal(t, admission.Admitted, r)

	labels := map[string]string{"transport": "http", "class": "normal", "reason": "timeout"}
	before := admMetric(t, "keyorix_admission_refused_total", labels)
	waitingBefore := admMetric(t, "keyorix_admission_waiting", nil)
	ctx, cancel := context.WithCancel(context.Background())
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { h.ServeHTTP(w, admissionTestReq(ctx)); close(done) }()
	require.Eventually(t, func() bool { return admMetric(t, "keyorix_admission_waiting", nil) == waitingBefore+1 }, time.Second, time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a disconnected client's request kept waiting for max_wait")
	}
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Equal(t, "3", w.Header().Get("Retry-After"))
	require.Equal(t, admissionRefusedBody, w.Body.String())
	require.Zero(t, ran.Load(), "a refused request runs no handler")
	require.Equal(t, before+1, admMetric(t, "keyorix_admission_refused_total", labels))
	require.Equal(t, waitingBefore, admMetric(t, "keyorix_admission_waiting", nil), "the waiting gauge is back")

	hold()
	requireAllSlotsFree(t, cfg)
}

// TestAdmission_RetryAfterIsTheConfiguredValue: the Retry-After of a refusal is
// server.admission.retry_after_seconds, and the ADR default (2) when unset.
func TestAdmission_RetryAfterIsTheConfiguredValue(t *testing.T) {
	for _, tc := range []struct {
		set  int
		want string
	}{{0, "2"}, {1, "1"}, {17, "17"}} {
		cfg := &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWait: "1ms", RetryAfterSeconds: tc.set}
		h := Admission(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		hold, _ := admission.For(cfg).Admit(context.Background(), admission.HTTP, admission.Normal)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, admissionTestReq(context.Background()))
		hold()
		require.Equal(t, http.StatusServiceUnavailable, w.Code)
		require.Equal(t, tc.want, w.Header().Get("Retry-After"), "retry_after_seconds=%d", tc.set)
		require.Equal(t, mimeJSON, w.Header().Get(hdrContentType))
	}
}

// TestAdmission_RaceWithPanicsAndDisconnectsLeavesNoSlot: many concurrent
// requests through Recovery and Admission, some panicking, some whose client goes
// away while queued, some over the limit. Every answer is 200, 500 or 503; the
// handlers never run more than max_in_flight at once; afterwards every slot is
// free, none is over-released and the gauges are back.
func TestAdmission_RaceWithPanicsAndDisconnectsLeavesNoSlot(t *testing.T) {
	cfg := &config.AdmissionConfig{Enabled: true, MaxInFlight: 3, MaxWaiting: 4, MaxWait: "2ms"}
	var running, peak atomic.Int64
	inner := Admission(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := running.Add(1)
		defer running.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(200 * time.Microsecond)
		if r.Header.Get("X-Mode") == "panic" {
			panic("handler panic")
		}
		w.WriteHeader(http.StatusOK)
	}))
	h := Recovery()(inner)
	inFlightBefore := admMetric(t, "keyorix_admission_in_flight", map[string]string{"class": "normal"})
	waitingBefore := admMetric(t, "keyorix_admission_waiting", nil)

	var wg sync.WaitGroup
	var codes sync.Map
	for i := range 400 {
		wg.Go(func() {
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if i%4 == 1 {
				ctx, cancel = context.WithTimeout(context.Background(), 300*time.Microsecond)
			}
			defer cancel()
			req := admissionTestReq(ctx)
			if i%5 == 0 {
				req.Header.Set("X-Mode", "panic")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			v, _ := codes.LoadOrStore(w.Code, new(atomic.Int64))
			v.(*atomic.Int64).Add(1)
		})
	}
	wg.Wait()

	codes.Range(func(k, _ any) bool {
		require.Contains(t, []int{http.StatusOK, http.StatusInternalServerError, http.StatusServiceUnavailable}, k.(int))
		return true
	})
	_, sawPanic := codes.Load(http.StatusInternalServerError)
	require.True(t, sawPanic, "the run must include recovered panics")
	require.LessOrEqual(t, peak.Load(), int64(cfg.MaxInFlight))
	require.Equal(t, inFlightBefore, admMetric(t, "keyorix_admission_in_flight", map[string]string{"class": "normal"}))
	require.Equal(t, waitingBefore, admMetric(t, "keyorix_admission_waiting", nil))
	requireAllSlotsFree(t, cfg)
}
