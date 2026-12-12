package main

import (
	"crypto/tls"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// createTLSConfig is createHTTPTLSConfig without the byo reload events: the
// shorthand the TLS tests use. Production calls createHTTPTLSConfig directly
// (http_server.go), so the shorthand lives here, not in non-test code.
func createTLSConfig(cfg *config.Config) (*tls.Config, error) {
	return createHTTPTLSConfig(cfg, servercert.Events{})
}
