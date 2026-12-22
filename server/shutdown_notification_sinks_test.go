package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
)

// wireWebhookForShutdownTest wires a webhook channel at endpoint through the
// real boot step and returns the core it was wired on.
func wireWebhookForShutdownTest(t *testing.T, endpoint string) *core.KeyorixCore {
	t.Helper()
	t.Setenv("KEYORIX_NOTIFY_WEBHOOK_SIGNING_SECRET", "")
	cfg := &config.Config{}
	cfg.Notifications.Webhook = config.NotificationWebhookConfig{
		Enabled: true, Endpoint: endpoint, AllowPrivateNetworkTarget: true, AllowInsecureTransport: true,
	}
	coreService := core.NewKeyorixCore(nil)
	require.NoError(t, wireNotificationChannels(&coreWiring{cfg: cfg, core: coreService}))
	return coreService
}

// TestCloseNotificationSinks_DeliversQueuedEvent: an event still queued when
// shutdown starts reaches the webhook instead of being dropped (#5818).
func TestCloseNotificationSinks_DeliversQueuedEvent(t *testing.T) {
	var mu sync.Mutex
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		got++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	coreService := wireWebhookForShutdownTest(t, srv.URL+"/hook")
	broadcast, _ := coreService.NotificationSinks()
	require.NotNil(t, broadcast)
	for range 3 {
		require.True(t, broadcast.Deliver(core.NotificationEvent{Type: "compliance.digest"}))
	}

	closeNotificationSinks(coreService)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 3, got, "every queued event must be delivered before shutdown returns")
}

// TestCloseNotificationSinks_DeadEndpointEndsWithinLimitAndLogsDrops: a webhook
// that never answers must not hold shutdown past the limit; each undelivered
// event is logged as dropped with channel and event type, and the log has
// neither the endpoint nor its token (#5818).
func TestCloseNotificationSinks_DeadEndpointEndsWithinLimitAndLogsDrops(t *testing.T) {
	const token = "tok-in-the-webhook-path-123456"
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(hang) })
	coreService := wireWebhookForShutdownTest(t, srv.URL+"/hook/"+token)
	broadcast, recipient := coreService.NotificationSinks()
	require.Nil(t, recipient, "a webhook is not recipient-addressable")
	for _, typ := range []string{"rotation.failed", "compliance.digest", "anomaly.alert"} {
		require.True(t, broadcast.Deliver(core.NotificationEvent{Type: typ, Title: "TITLE-MUST-NOT-LOG"}))
	}

	var elapsed time.Duration
	out := captureLogs(func() {
		start := time.Now()
		closeNotificationSinksWithin([]core.NotificationSink{broadcast, recipient}, 200*time.Millisecond)
		elapsed = time.Since(start)
	})

	assert.Less(t, elapsed, 3*time.Second, "shutdown must end within the limit, not wait for the dead webhook")
	for _, typ := range []string{"rotation.failed", "compliance.digest", "anomaly.alert"} {
		assert.Contains(t, out, `notifychan: webhook delivery abandoned on shutdown: dropped undelivered notification (event type "`+typ+`")`)
	}
	for _, leak := range []string{token, "/hook", srv.URL, "TITLE-MUST-NOT-LOG"} {
		assert.NotContains(t, out, leak)
	}
}
