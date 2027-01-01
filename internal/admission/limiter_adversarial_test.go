package admission

// ADMISSION-TESTS-1: the independent adversarial pass over the limiter. Each test
// states the property it pins; the mutants that turn each one red are listed in
// the PR body.

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

var (
	allTransports = []Transport{HTTP, GRPC}
	allClasses    = []Class{Normal, Export, Narrowing, Emergency}
	allReasons    = []Reason{ReasonTimeout, ReasonQueueFull}
)

// metricSnap is every series of the admission counters and gauges over their
// closed label sets, so a test can assert which ones moved and by how much.
type metricSnap struct {
	refused    map[[3]string]float64
	exempt     map[[2]string]float64
	inFlight   map[Class]float64
	waiting    float64
	waitCounts map[string]uint64
}

func histCount(o prometheus.Observer) uint64 {
	m := &dto.Metric{}
	if err := o.(prometheus.Metric).Write(m); err != nil {
		panic(err)
	}
	return m.GetHistogram().GetSampleCount()
}

func snap() metricSnap {
	s := metricSnap{
		refused:    map[[3]string]float64{},
		exempt:     map[[2]string]float64{},
		inFlight:   map[Class]float64{},
		waiting:    testutil.ToFloat64(waitingGauge),
		waitCounts: map[string]uint64{},
	}
	for _, tr := range allTransports {
		for _, c := range allClasses {
			for _, r := range allReasons {
				s.refused[[3]string{string(tr), string(c), string(r)}] = testutil.ToFloat64(refusedTotal.WithLabelValues(string(tr), string(c), string(r)))
			}
			s.exempt[[2]string{string(tr), string(c)}] = testutil.ToFloat64(exemptTotal.WithLabelValues(string(tr), string(c)))
		}
	}
	for _, c := range allClasses {
		s.inFlight[c] = testutil.ToFloat64(inFlight.WithLabelValues(string(c)))
	}
	for _, o := range []string{"admitted", "refused"} {
		s.waitCounts[o] = histCount(waitSeconds.WithLabelValues(o))
	}
	return s
}

// refusedDelta returns the series of refusedTotal that moved between a and b.
func refusedDelta(a, b metricSnap) map[[3]string]float64 {
	out := map[[3]string]float64{}
	for k, v := range b.refused {
		if d := v - a.refused[k]; d != 0 {
			out[k] = d
		}
	}
	return out
}

func exemptDelta(a, b metricSnap) map[[2]string]float64 {
	out := map[[2]string]float64{}
	for k, v := range b.exempt {
		if d := v - a.exempt[k]; d != 0 {
			out[k] = d
		}
	}
	return out
}

// requireDrained asserts that l holds no slot, no export slot and no waiter, and
// that the process-wide gauges are back where they were at base.
func requireDrained(t *testing.T, l *Limiter, base metricSnap) {
	t.Helper()
	require.Zero(t, len(l.slots), "normal slots leaked")
	require.Zero(t, len(l.exports), "export slots leaked")
	require.Zero(t, l.waiting.Load(), "waiting count leaked")
	now := snap()
	require.Equal(t, base.waiting, now.waiting, "keyorix_admission_waiting did not return to its start value")
	for _, c := range allClasses {
		require.Equal(t, base.inFlight[c], now.inFlight[c], "keyorix_admission_in_flight{class=%q} did not return to its start value", c)
	}
}

// TestLimiter_RaceAccountingReturnsToZero: many goroutines admit, cancel while
// queued, time out while queued and panic in the "handler", over every class
// and both transports. While it runs, the admitted normal+export work never
// exceeds max_in_flight, exports never exceed their sub-limit and waiters never
// exceed max_waiting; exempt classes are never refused. At the end no slot, export
// slot or waiter is left, the gauges are back to their start values, and the
// counters moved by exactly the refusals and exemptions the callers saw.
func TestLimiter_RaceAccountingReturnsToZero(t *testing.T) {
	const maxIn, maxExp, maxWaiting = 4, 2, 6
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: maxIn, ExportMaxInFlight: maxExp, MaxWaiting: maxWaiting, MaxWait: "3ms"})
	base := snap()

	var (
		running, runningExp, peak, peakExp atomic.Int64
		refusals                           sync.Map // [3]string -> *atomic.Int64
		exempts                            sync.Map // [2]string -> *atomic.Int64
		admittedSlot, panics               atomic.Int64
		violation                          atomic.Value
	)
	bump := func(m *sync.Map, k any) {
		v, _ := m.LoadOrStore(k, new(atomic.Int64))
		v.(*atomic.Int64).Add(1)
	}
	setMax := func(a *atomic.Int64, v int64) {
		for {
			old := a.Load()
			if v <= old || a.CompareAndSwap(old, v) {
				return
			}
		}
	}

	stop := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			// waiting is raised before the max_waiting check and lowered again on
			// queue_full, so it may pass max_waiting for an instant; it never goes below 0.
			if l.waiting.Load() < 0 {
				violation.Store("waiting went negative")
			}
			if len(l.slots) > maxIn || len(l.exports) > maxExp {
				violation.Store("slot channel over capacity")
			}
			runtime.Gosched()
		}
	})

	// handler runs like the middleware's: release is deferred in the handler's
	// goroutine, and a panic is recovered above it (Recovery).
	handler := func(release func(), class Class, doPanic bool, hold time.Duration) {
		defer func() {
			if recover() != nil {
				panics.Add(1)
			}
		}()
		defer release()
		if !class.Exempt() {
			setMax(&peak, running.Add(1))
			defer running.Add(-1)
			if class == Export {
				setMax(&peakExp, runningExp.Add(1))
				defer runningExp.Add(-1)
			}
		}
		time.Sleep(hold)
		if doPanic {
			panic("handler panic")
		}
	}

	const workers, iters = 48, 60
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range iters {
				n := w*iters + i
				class := allClasses[n%len(allClasses)]
				tr := allTransports[(n/4)%2]
				ctx, cancel := context.Background(), context.CancelFunc(func() {})
				switch n % 5 {
				case 1: // client goes away while queued
					ctx, cancel = context.WithCancel(context.Background())
					time.AfterFunc(time.Duration(n%3)*200*time.Microsecond, cancel)
				case 2: // request deadline ends while queued
					ctx, cancel = context.WithTimeout(context.Background(), time.Duration(n%4)*300*time.Microsecond)
				}
				release, r := l.Admit(ctx, tr, class)
				cancel()
				if r != Admitted {
					if class.Exempt() {
						violation.Store("exempt class refused")
					}
					if release != nil {
						violation.Store("refusal returned a release func")
					}
					label := class
					if label != Export {
						label = Normal
					}
					bump(&refusals, [3]string{string(tr), string(label), string(r)})
					continue
				}
				if class.Exempt() {
					bump(&exempts, [2]string{string(tr), string(class)})
				} else {
					admittedSlot.Add(1)
				}
				handler(release, class, n%7 == 0, time.Duration(n%3)*100*time.Microsecond)
				release() // a second release after the deferred one must be a no-op
			}
		})
	}
	workersDone := make(chan struct{})
	go func() { wg.Wait(); close(workersDone) }()
	select {
	case <-workersDone:
	case <-time.After(time.Minute):
		t.Fatal("workers still running after a minute: a release blocked (over-released slot?) or a waiter never woke")
	}
	close(stop)
	sampler.Wait()

	if v := violation.Load(); v != nil {
		t.Fatal(v)
	}
	require.LessOrEqual(t, peak.Load(), int64(maxIn), "more than max_in_flight admitted at once")
	require.LessOrEqual(t, peakExp.Load(), int64(maxExp), "more than export_max_in_flight exports at once")
	require.Positive(t, panics.Load(), "the run must include panicking handlers")
	requireDrained(t, l, base)

	end := snap()
	gotRefused := refusedDelta(base, end)
	var nRefused float64
	refusals.Range(func(k, v any) bool {
		want := float64(v.(*atomic.Int64).Load())
		nRefused += want
		require.Equal(t, want, gotRefused[k.([3]string)], "keyorix_admission_refused_total%v", k)
		delete(gotRefused, k.([3]string))
		return true
	})
	require.Empty(t, gotRefused, "refused_total moved for series no caller saw refused")
	require.Positive(t, nRefused, "the run must include refusals")
	gotExempt := exemptDelta(base, end)
	exempts.Range(func(k, v any) bool {
		require.Equal(t, float64(v.(*atomic.Int64).Load()), gotExempt[k.([2]string)], "keyorix_admission_exempt_total%v", k)
		delete(gotExempt, k.([2]string))
		return true
	})
	require.Empty(t, gotExempt, "exempt_total moved for series no caller saw exempt")
	require.Equal(t, uint64(nRefused), end.waitCounts["refused"]-base.waitCounts["refused"], "one refused wait observation per refusal")
	require.Equal(t, uint64(admittedSlot.Load()), end.waitCounts["admitted"]-base.waitCounts["admitted"], "one admitted wait observation per slot admission")
}

// TestLimiter_CancelWhileQueuedTakesNoSlot: a waiter whose client goes away ends
// its wait at once with a timeout refusal, gives back its queue place, and does
// not take the slot that frees later: the next caller gets it.
func TestLimiter_CancelWhileQueuedTakesNoSlot(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 1, MaxWait: "5s"})
	base := snap()
	hold, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Reason, 1)
	go func() {
		rel, r := l.Admit(ctx, HTTP, Normal)
		require.Nil(t, rel)
		done <- r
	}()
	require.Eventually(t, func() bool { return l.waiting.Load() == 1 }, time.Second, time.Millisecond)
	require.Equal(t, base.waiting+1, testutil.ToFloat64(waitingGauge), "the waiter is visible in keyorix_admission_waiting")
	start := time.Now()
	cancel()
	select {
	case r := <-done:
		require.Equal(t, ReasonTimeout, r)
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled waiter kept waiting")
	}
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, map[[3]string]float64{{"http", "normal", "timeout"}: 1}, refusedDelta(base, snap()))

	hold()
	next, r := l.Admit(context.Background(), GRPC, Normal)
	require.Equal(t, Admitted, r, "the slot went to the next caller, not to the cancelled waiter")
	next()
	requireDrained(t, l, base)
}

// TestLimiter_RetryAfterSeconds: the configured value is what a refusal carries;
// unset, zero or negative falls back to the ADR default, and a nil (disabled)
// limiter reports the default too.
func TestLimiter_RetryAfterSeconds(t *testing.T) {
	require.Equal(t, 7, newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, RetryAfterSeconds: 7}).RetryAfterSeconds())
	require.Equal(t, 2, config.DefaultAdmissionRetryAfterSeconds, "ADR-142 section 6 default")
	for _, v := range []int{0, -5} {
		require.Equal(t, config.DefaultAdmissionRetryAfterSeconds, newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, RetryAfterSeconds: v}).RetryAfterSeconds(), v)
	}
	var nilL *Limiter
	require.Equal(t, config.DefaultAdmissionRetryAfterSeconds, nilL.RetryAfterSeconds())
}
