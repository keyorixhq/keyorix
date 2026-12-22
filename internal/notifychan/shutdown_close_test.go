package notifychan

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
)

// shutdownLog redirects the standard logger into a buffer for the test. The
// restore is registered first, so it runs after any cleanup the test adds later
// (a worker that is still writing must be stopped before the writer is swapped).
func shutdownLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

// TestDeliverer_CloseContext_DeliversQueuedEvents: events queued when shutdown
// starts are sent, not dropped (#5818).
func TestDeliverer_CloseContext_DeliversQueuedEvents(t *testing.T) {
	buf := shutdownLog(t)
	var mu sync.Mutex
	var got []string
	d := newDeliverer("webhook", 8, time.Millisecond, func(_ context.Context, ev core.NotificationEvent) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ev.Type)
		return false, nil
	})
	for _, typ := range []string{"a", "b", "c"} {
		d.enqueue(core.NotificationEvent{Type: typ})
	}

	d.closeContext(context.Background())

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"a", "b", "c"}, got, "every queued event must be delivered, in order")
	assert.NotContains(t, buf.String(), "dropped", "nothing may be logged as dropped when everything was delivered")
}

// TestDeliverer_CloseContext_DeadEndpointEndsWithinLimitAndLogsDrops: a send that
// never completes on its own (a dead endpoint) must not hold shutdown past the
// limit, and every undelivered event, the in-flight one included, is logged as
// dropped with the channel and event type (#5818).
func TestDeliverer_CloseContext_DeadEndpointEndsWithinLimitAndLogsDrops(t *testing.T) {
	buf := shutdownLog(t)
	var sends atomic.Int32
	d := newDeliverer("webhook", 8, time.Millisecond, func(ctx context.Context, _ core.NotificationEvent) (bool, error) {
		sends.Add(1)
		<-ctx.Done()
		return true, ctx.Err()
	})
	for _, typ := range []string{"secret.shared", "share.revoked", "anomaly.alert"} {
		d.enqueue(core.NotificationEvent{Type: typ, Title: "TITLE-MUST-NOT-LOG", Message: "MESSAGE-MUST-NOT-LOG", Email: "who@example.invalid"})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	d.closeContext(ctx)

	assert.Less(t, time.Since(start), 2*time.Second, "shutdown must end within the limit, not wait for the dead endpoint")
	assert.Equal(t, int32(1), sends.Load(), "after the limit no further send may start")
	logged := buf.String()
	for _, typ := range []string{"secret.shared", "share.revoked", "anomaly.alert"} {
		assert.Contains(t, logged, `notifychan: webhook delivery abandoned on shutdown: dropped undelivered notification (event type "`+typ+`")`)
	}
	for _, leak := range []string{"TITLE-MUST-NOT-LOG", "MESSAGE-MUST-NOT-LOG", "who@example.invalid"} {
		assert.NotContains(t, logged, leak, "a drop line names channel and event type only")
	}
}

// TestDeliverer_CloseContext_SendThatIgnoresItsContextCannotHoldShutdown: the
// bound holds even when a send does not honour cancellation (shutdownGrace).
func TestDeliverer_CloseContext_SendThatIgnoresItsContextCannotHoldShutdown(t *testing.T) {
	buf := shutdownLog(t)
	release := make(chan struct{})
	d := newDeliverer("email", 8, time.Millisecond, func(_ context.Context, _ core.NotificationEvent) (bool, error) {
		<-release
		return false, nil
	})
	t.Cleanup(func() {
		close(release)
		d.wg.Wait()
	})
	d.enqueue(core.NotificationEvent{Type: "stuck"})
	d.enqueue(core.NotificationEvent{Type: "behind-the-stuck-one"})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	d.closeContext(ctx)

	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Contains(t, buf.String(), "worker still busy")
}

// TestChatSink_CloseContext_HungEndpointDropsAreLoggedWithoutTheToken drives a
// real sink against a real endpoint that never answers: shutdown ends within
// the limit, the drops are logged, and the webhook URL (its path is the bearer
// token) is not in the log (#5818).
func TestChatSink_CloseContext_HungEndpointDropsAreLoggedWithoutTheToken(t *testing.T) {
	const token = "xoxb-shutdown-token-1234567890"
	buf := shutdownLog(t)
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(hang) })

	sink, err := newChat(ChatConfig{Kind: ChatSlack, WebhookURL: srv.URL + "/services/T000/B000/" + token}, time.Millisecond)
	require.NoError(t, err)
	for _, typ := range []string{"first", "second"} {
		sink.Deliver(core.NotificationEvent{Type: typ})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	sink.CloseContext(ctx)

	assert.Less(t, time.Since(start), 3*time.Second)
	logged := buf.String()
	assert.Contains(t, logged, `notifychan: slack delivery abandoned on shutdown: dropped undelivered notification (event type "first")`)
	assert.Contains(t, logged, `notifychan: slack delivery abandoned on shutdown: dropped undelivered notification (event type "second")`)
	assert.NotContains(t, logged, token)
	assert.NotContains(t, logged, "services/T000/B000")
	assert.NotContains(t, logged, srv.URL, "not even the host: a drop line names channel and event type only")
}

type closableSink struct{ closed atomic.Int32 }

func (*closableSink) Deliver(core.NotificationEvent) bool { return true }
func (s *closableSink) CloseContext(context.Context)      { s.closed.Add(1) }

type deliverOnlySink struct{}

func (deliverOnlySink) Deliver(core.NotificationEvent) bool { return true }

// TestMultiSink_CloseContext_ClosesEveryWrappedSink: the fan-out sink closes all
// of its sinks and skips one that has no close (#5818).
func TestMultiSink_CloseContext_ClosesEveryWrappedSink(t *testing.T) {
	a, b := &closableSink{}, &closableSink{}
	m := NewMulti(a, deliverOnlySink{}, b)

	cl, ok := m.(ContextCloser)
	require.True(t, ok, "NewMulti of several sinks must be closable")
	cl.CloseContext(context.Background())

	assert.Equal(t, int32(1), a.closed.Load())
	assert.Equal(t, int32(1), b.closed.Load())
}
