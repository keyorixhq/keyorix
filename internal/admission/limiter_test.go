package admission

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

func newTestLimiter(t *testing.T, cfg config.AdmissionConfig) *Limiter {
	t.Helper()
	cfg.Enabled = true
	l := New(cfg)
	require.NotNil(t, l)
	return l
}

func TestLimiter_DisabledIsNil(t *testing.T) {
	require.Nil(t, New(config.AdmissionConfig{MaxInFlight: 4}))
	require.Nil(t, For(&config.AdmissionConfig{MaxInFlight: 4}))
	var l *Limiter
	release, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	release()
}

func TestLimiter_ForSharesOneLimiterPerConfig(t *testing.T) {
	cfg := &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWait: "1ms"}
	require.Same(t, For(cfg), For(cfg))
	release, r := For(cfg).Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	defer release()
	_, r = For(cfg).Admit(context.Background(), GRPC, Normal)
	require.Equal(t, ReasonTimeout, r, "the gRPC side sees the slot the HTTP side holds")
}

func TestLimiter_TimeoutThenAdmitsAfterRelease(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWait: "10ms"})
	release, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	start := time.Now()
	_, r = l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, ReasonTimeout, r)
	require.GreaterOrEqual(t, time.Since(start), 10*time.Millisecond, "waits max_wait before refusing")
	release()
	second := make(chan struct{})
	go func() { release(); close(second) }() // idempotent: must not free a slot it does not hold
	select {
	case <-second:
	case <-time.After(time.Second):
		t.Fatal("a second release blocked: release is not idempotent")
	}
	r1, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	_, r = l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, ReasonTimeout, r, "a double release did not free a second slot")
	r1()
}

func TestLimiter_WaiterGetsFreedSlot(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWait: "2s"})
	release, _ := l.Admit(context.Background(), HTTP, Normal)
	go func() { time.Sleep(20 * time.Millisecond); release() }()
	r2, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	r2()
}

func TestLimiter_QueueFullRefusesWithoutWaiting(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 1, MaxWait: "500ms"})
	release, _ := l.Admit(context.Background(), HTTP, Normal)
	defer release()
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = l.Admit(context.Background(), HTTP, Normal) }) // the one waiter
	require.Eventually(t, func() bool { return l.waiting.Load() == 1 }, time.Second, time.Millisecond)
	start := time.Now()
	_, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, ReasonQueueFull, r)
	require.Less(t, time.Since(start), 100*time.Millisecond, "queue_full does not wait")
	wg.Wait()
}

func TestLimiter_ContextEndStopsTheWait(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWait: "5s"})
	release, _ := l.Admit(context.Background(), HTTP, Normal)
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, r := l.Admit(ctx, HTTP, Normal)
	require.Equal(t, ReasonTimeout, r)
	require.Less(t, time.Since(start), time.Second)
}

func TestLimiter_ExemptClassesNeverRefused(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 1, MaxWaiting: 1, MaxWait: "1ms"})
	release, _ := l.Admit(context.Background(), HTTP, Normal)
	defer release()
	for _, c := range []Class{Narrowing, Emergency} {
		for range 100 {
			rel, r := l.Admit(context.Background(), GRPC, c)
			require.Equal(t, Admitted, r, c)
			defer rel()
		}
	}
}

// An export takes an export slot and a normal one; an export refused for want
// of a normal slot gives its export slot back.
func TestLimiter_ExportSubLimit(t *testing.T) {
	l := newTestLimiter(t, config.AdmissionConfig{MaxInFlight: 2, ExportMaxInFlight: 1, MaxWait: "5ms"})
	e1, r := l.Admit(context.Background(), HTTP, Export)
	require.Equal(t, Admitted, r)
	_, r = l.Admit(context.Background(), HTTP, Export)
	require.Equal(t, ReasonTimeout, r, "export sub-limit is 1")
	n1, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r, "normal slot 2 of 2 is free")
	e1()
	n2, r := l.Admit(context.Background(), HTTP, Normal)
	require.Equal(t, Admitted, r)
	_, r = l.Admit(context.Background(), HTTP, Export)
	require.Equal(t, ReasonTimeout, r, "export slot free but no normal slot")
	n1()
	n2()
	e2, r := l.Admit(context.Background(), HTTP, Export)
	require.Equal(t, Admitted, r, "the refused export gave its export slot back")
	e2()
}
