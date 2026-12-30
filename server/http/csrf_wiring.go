package http

import (
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// newCSRFProtection returns the session-bound CSRF protection over the shared
// key ring in storage (system_metadata), so every replica and every restart
// mints and verifies the same tokens. The ring is loaded on first use; until
// it loads, cookie-authenticated changes are refused.
func newCSRFProtection(cfg *config.Config, coreService *core.KeyorixCore) *customMiddleware.CSRFProtection {
	var store customMiddleware.CSRFKeyStore
	if coreService != nil {
		if st := coreService.Storage(); st != nil {
			store = st
		}
	}
	return customMiddleware.NewCSRFProtection(store, cfg.Server.HTTP.TLS.Enabled)
}
