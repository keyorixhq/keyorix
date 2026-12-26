package http

import (
	"net/http"
	"os"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/i18n"
)

// TestNoServiceWorkerShipped pins WEB-HARDEN-TAILS-1 F4: the web UI ships no service
// worker. A registered worker would keep API answers (revealed secrets included) in
// Cache Storage, which INV-WEB-03's guard does not cover, so neither the file nor a
// route that serves it may exist. Without a file at /sw.js the SPA fallback answers
// with the HTML shell, which a browser refuses to register as a worker script.
func TestNoServiceWorkerShipped(t *testing.T) {
	_, err := os.Stat("../../web/public/sw.js")
	require.True(t, os.IsNotExist(err), "web/public/sw.js must not exist (stat err: %v)", err)

	require.NoError(t, i18n.InitializeForTesting())
	defer i18n.ResetForTesting()

	router, err := NewRouter(&config.Config{}, newTestCore(t))
	require.NoError(t, err)
	routes, ok := router.(chi.Routes)
	require.True(t, ok, "router %T does not expose chi.Routes", router)

	require.NoError(t, chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		require.NotEqual(t, "/sw.js", route, "%s %s: a route serves a service worker", method, route)
		return nil
	}))
}
