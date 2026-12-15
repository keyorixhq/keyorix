package k8ssync

// A server that keeps answering 429 with a long Retry-After must not hold one sync
// pass open for minutes: the pass has its own deadline (pass_timeout), the targets it
// did not finish keep their Secrets, and a shutdown signal still ends the pass at once.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// alwaysLimited answers every request 429 with Retry-After: 30 and counts them.
func alwaysLimited(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

// manyMappings is n mappings onto n different target Secrets, so a pass fetches n times.
func manyMappings(n int) []SecretMapping {
	ms := make([]SecretMapping, 0, n)
	for i := range n {
		ms = append(ms, SecretMapping{Ref: fmt.Sprintf("production/s%d", i), Namespace: "app", Name: fmt.Sprintf("creds-%d", i), Key: "K"})
	}
	return ms
}

// ctxSink wraps fakeSink and, like the real RESTSink (http.NewRequestWithContext), fails
// every call whose context has ended. The plain fakeSink ignores ctx, which hid a pass
// deadline that voided phase 2.
type ctxSink struct{ *fakeSink }

func (s ctxSink) Get(ctx context.Context, ns, name string) (map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.fakeSink.Get(ctx, ns, name)
}

func (s ctxSink) Apply(ctx context.Context, ns, name string, data map[string][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.fakeSink.Apply(ctx, ns, name, data)
}

func (s ctxSink) Delete(ctx context.Context, ns, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.fakeSink.Delete(ctx, ns, name)
}

// blockingFetcher answers the refs in values at once and blocks every other ref until
// its context ends (a fetch stuck in a 429 Retry-After wait).
type blockingFetcher struct{ values map[string][]byte }

func (f blockingFetcher) Fetch(ctx context.Context, ref string) ([]byte, error) {
	if v, ok := f.values[ref]; ok {
		return v, nil
	}
	<-ctx.Done()
	return nil, fmt.Errorf("%w: %v", ErrTimeout, ctx.Err())
}

// A pass whose deadline fires while one fetch is still waiting must still apply the
// targets whose fetch finished: only the unfinished target is held.
func TestSync_PassDeadlineStillAppliesFetchedTargets(t *testing.T) {
	values := map[string][]byte{}
	for i := range 9 {
		values[fmt.Sprintf("production/s%d", i)] = []byte("v")
	}
	sink := newFakeSink()
	e := NewEngine(blockingFetcher{values: values}, ctxSink{sink}, WithPassTimeout(200*time.Millisecond))
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }

	res := Sync(context.Background(), e, manyMappings(10), logf)

	assert.Len(t, sink.applied, 9, "targets fetched before the deadline are still applied")
	assert.Equal(t, 9, res.Created)
	assert.Equal(t, 1, res.Failed)
	assert.Equal(t, 1, res.KeyorixUnreachable)
	assert.NotContains(t, sink.applied, "app/creds-9", "the unfinished target is not written")
	assert.Empty(t, sink.deleted)
	assert.True(t, anyContains(logged, "pass deadline of 200ms reached"), "the log must say why the pass ended: %v", logged)
}

func TestSync_PassDeadlineBoundsRateLimitedPass(t *testing.T) {
	srv, requests := alwaysLimited(t)
	sink := newFakeSink()
	// Pre-existing Secrets the pass must leave alone.
	for _, m := range manyMappings(20) {
		sink.existing[sink.key(m.Namespace, m.Name)] = map[string][]byte{"K": []byte("old")}
		sink.owned[sink.key(m.Namespace, m.Name)] = true
	}
	e := NewEngine(NewKeyorixFetcher(srv.URL, "tok", 7), ctxSink{sink}, WithPassTimeout(400*time.Millisecond))
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }

	start := time.Now()
	res := Sync(context.Background(), e, manyMappings(20), logf)
	elapsed := time.Since(start)

	assert.Less(t, elapsed, 3*time.Second, "one pass must end at its deadline, not after the Retry-After waits (20 mappings x 4 x 30s)")
	assert.Equal(t, 20, res.Failed, "every unfinished target counts as failed")
	assert.Equal(t, 20, res.KeyorixUnreachable, "a timed-out fetch is the could-not-answer class, never 'upstream gone'")
	assert.Zero(t, res.Revoked)
	assert.Empty(t, sink.applied, "no Secret written")
	assert.Empty(t, sink.deleted, "no Secret removed")
	for k, v := range sink.existing {
		assert.Equal(t, "old", string(v["K"]), "existing Secret %s untouched", k)
	}
	assert.Equal(t, int64(1), requests.Load(), "once the deadline passed no further request is sent")
	assert.True(t, anyContains(logged, "pass deadline of 400ms reached"), "the log must say why the pass ended: %v", logged)
}

func TestSync_ParentCancelEndsPassWithoutDeadlineMessage(t *testing.T) {
	srv, _ := alwaysLimited(t)
	e := NewEngine(NewKeyorixFetcher(srv.URL, "tok", 7), newFakeSink(), WithPassTimeout(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }

	start := time.Now()
	res := Sync(ctx, e, manyMappings(5), logf)

	assert.Less(t, time.Since(start), 3*time.Second, "cancelling the parent context ends the pass during the Retry-After wait")
	assert.Equal(t, 5, res.Failed)
	assert.False(t, anyContains(logged, "pass deadline"), "a shutdown is not a deadline: %v", logged)
}

func TestSync_PassWithoutRateLimitIgnoresDeadline(t *testing.T) {
	f := &fakeFetcher{values: map[string][]byte{"production/s0": []byte("v")}}
	e := NewEngine(f, newFakeSink(), WithPassTimeout(time.Minute))
	var logged []string
	res := Sync(context.Background(), e, manyMappings(1), func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	assert.Equal(t, 1, res.Created)
	assert.False(t, anyContains(logged, "pass deadline"))
}

func TestNewEngine_DefaultPassTimeout(t *testing.T) {
	assert.Equal(t, DefaultPassTimeout, NewEngine(&fakeFetcher{}, newFakeSink()).passTimeout)
	assert.Equal(t, 10*time.Minute, DefaultPassTimeout)
	assert.Equal(t, DefaultPassTimeout, NewEngine(&fakeFetcher{}, newFakeSink(), WithPassTimeout(0)).passTimeout, "a non-positive value cannot switch the bound off")
	assert.Equal(t, DefaultPassTimeout, NewEngine(&fakeFetcher{}, newFakeSink(), WithPassTimeout(-time.Second)).passTimeout)
}

func TestLoadConfig_PassTimeout(t *testing.T) {
	const head = "keyorix_url: https://k\nproject_id: 1\nmappings:\n  - {ref: e/n, namespace: ns, name: s, key: K}\n"

	cfg, err := LoadConfig(writeConfig(t, head))
	require.NoError(t, err)
	assert.Equal(t, DefaultPassTimeout, cfg.GetPassTimeout(), "unset: the default")

	cfg, err = LoadConfig(writeConfig(t, head+"pass_timeout: 90s\n"))
	require.NoError(t, err)
	assert.Equal(t, 90*time.Second, cfg.GetPassTimeout())

	for _, bad := range []string{"pass_timeout: soon\n", "pass_timeout: 0s\n", "pass_timeout: -5m\n", "pass_timeout: 0\n"} {
		_, err := LoadConfig(writeConfig(t, head+bad))
		require.Error(t, err, bad)
		assert.Contains(t, err.Error(), "pass_timeout", bad)
	}
}

func anyContains(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
