package admission

// ADMISSION-TESTS-1 item 3: every refusal and every exempt admission moves
// exactly one counter series with the right labels, and the gauges return.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestLimiter_EveryRefusalCountsOnceWithItsClass: each refusal shape moves exactly
// one keyorix_admission_refused_total series, with its transport, class and
// reason, plus one refused wait observation, and never the exempt counter. An
// export refused for want of a normal slot is still labelled export. A class
// string that is not in the closed set is counted, and refused, as normal.
func TestLimiter_EveryRefusalCountsOnceWithItsClass(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   config.AdmissionConfig
		hold  []Class
		wait  bool // park one waiter first so the next caller meets a full queue
		tr    Transport
		class Class
		want  [3]string
	}{
		{"normal timeout http", config.AdmissionConfig{MaxInFlight: 1, MaxWait: "2ms"}, []Class{Normal}, false, HTTP, Normal, [3]string{"http", "normal", "timeout"}},
		{"normal timeout grpc", config.AdmissionConfig{MaxInFlight: 1, MaxWait: "2ms"}, []Class{Normal}, false, GRPC, Normal, [3]string{"grpc", "normal", "timeout"}},
		{"normal queue_full", config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 1, MaxWait: "5s"}, []Class{Normal}, true, HTTP, Normal, [3]string{"http", "normal", "queue_full"}},
		{"export at the export sub-limit", config.AdmissionConfig{MaxInFlight: 4, ExportMaxInFlight: 1, MaxWait: "2ms"}, []Class{Export}, false, HTTP, Export, [3]string{"http", "export", "timeout"}},
		{"export with no normal slot", config.AdmissionConfig{MaxInFlight: 1, ExportMaxInFlight: 1, MaxWait: "2ms"}, []Class{Normal}, false, GRPC, Export, [3]string{"grpc", "export", "timeout"}},
		{"unknown class", config.AdmissionConfig{MaxInFlight: 1, MaxWait: "2ms"}, []Class{Normal}, false, HTTP, Class("break-glass"), [3]string{"http", "normal", "timeout"}},
		{"empty class", config.AdmissionConfig{MaxInFlight: 1, MaxWait: "2ms"}, []Class{Normal}, false, HTTP, Class(""), [3]string{"http", "normal", "timeout"}},
		{"case variant of emergency", config.AdmissionConfig{MaxInFlight: 1, MaxWait: "2ms"}, []Class{Normal}, false, HTTP, Class("Emergency"), [3]string{"http", "normal", "timeout"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLimiter(t, tc.cfg)
			for _, c := range tc.hold {
				rel, r := l.Admit(context.Background(), HTTP, c)
				require.Equal(t, Admitted, r)
				defer rel()
			}
			var parked sync.WaitGroup
			ctx, cancel := context.WithCancel(context.Background())
			if tc.wait {
				parked.Go(func() { _, _ = l.Admit(ctx, HTTP, Normal) })
				require.Eventually(t, func() bool { return l.waiting.Load() == 1 }, time.Second, time.Millisecond)
			}
			mid := snap()
			rel, r := l.Admit(context.Background(), tc.tr, tc.class)
			require.Nil(t, rel)
			require.Equal(t, Reason(tc.want[2]), r)
			after := snap()
			require.Equal(t, map[[3]string]float64{tc.want: 1}, refusedDelta(mid, after), "exactly one refused_total series moves, by one")
			require.Empty(t, exemptDelta(mid, after), "a refusal never counts as exempt")
			require.Equal(t, uint64(1), after.waitCounts["refused"]-mid.waitCounts["refused"])
			require.Equal(t, mid.inFlight, after.inFlight, "a refusal changes no in-flight gauge")
			cancel()
			parked.Wait()
		})
	}
}

// TestLimiter_ExemptCountsInFlightAndReturnsToZero: each exempt admission counts
// once in exempt_total under its own class and transport, raises in_flight for
// its class while it runs and lowers it once on release, however often release
// is called; it never touches a slot.
func TestLimiter_ExemptCountsInFlightAndReturnsToZero(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 1, MaxWait: "1ms"})
	base := snap()
	hold, _ := l.Admit(context.Background(), HTTP, Normal)
	defer hold()
	for _, tr := range allTransports {
		for _, c := range []Class{Narrowing, Emergency} {
			mid := snap()
			rel, r := l.Admit(context.Background(), tr, c)
			require.Equal(t, Admitted, r)
			require.Equal(t, map[[2]string]float64{{string(tr), string(c)}: 1}, exemptDelta(mid, snap()))
			require.Equal(t, mid.inFlight[c]+1, snap().inFlight[c])
			require.Equal(t, 1, len(l.slots), "an exempt request takes no slot")
			rel()
			rel()
			require.Equal(t, mid.inFlight[c], snap().inFlight[c], "a double release lowers in_flight once")
			require.Empty(t, refusedDelta(mid, snap()))
		}
	}
	hold()
	requireDrained(t, l, base)
}
