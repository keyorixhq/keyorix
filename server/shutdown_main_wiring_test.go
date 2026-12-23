package main

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMainClosesNotificationSinksOnShutdown pins the wiring that the
// closeNotificationSinks tests cannot reach: main defers closeNotificationSinks
// after closeStorageOnShutdown, so (defers run last-in first-out) the sinks are
// drained before the storage closes. Without that line those tests still pass
// and #5818 is back.
func TestMainClosesNotificationSinksOnShutdown(t *testing.T) {
	src, err := os.ReadFile("main.go")
	require.NoError(t, err)
	s := string(src)
	closeSinks := strings.Index(s, "defer closeNotificationSinks(coreService)")
	require.GreaterOrEqual(t, closeSinks, 0, "main.go must defer closeNotificationSinks(coreService)")
	storage := strings.Index(s, "defer func() { closeStorageOnShutdown(coreService, waitSchedulers) }()")
	require.GreaterOrEqual(t, storage, 0)
	assert.Greater(t, closeSinks, storage, "the sinks must be closed before the storage (deferred after it)")
}
