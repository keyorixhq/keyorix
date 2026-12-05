package admin

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// CheckTransportTLSPosture is the refusal half of the server's
// checkTransportTLSPosture (server/startup_checks.go), run by `admin diagnose`
// without its log lines: for each enabled listener, a tls.allowed_ciphers entry
// that is not a recognised secure suite, and a listener without TLS while
// security.require_transport_tls is set (met by server.certificates.source:
// proxy with a usable trusted_proxies, servercert.ProxyCleartextSatisfiesRequireTLS,
// the condition boot and posture share).
//
// It is a mirror, not shared code: package server's function stays where it is
// (another change edits its require_transport_tls condition), and package
// server cannot be imported here. TestDiagnoseTransportTLSMatchesBoot (package
// server) calls both over a matrix of configs and fails when their verdict or
// error text differs, so a change to either one has to be made in both.
func CheckTransportTLSPosture(cfg *config.Config) error {
	check := func(name string, inst config.ServerInstanceConfig) error {
		if !inst.Enabled {
			return nil
		}
		if _, err := inst.TLS.ResolveCipherSuites(nil); err != nil {
			return fmt.Errorf("%s %w", name, err)
		}
		if inst.TLS.Enabled || !cfg.Security.RequireTransportTLS {
			return nil
		}
		ok, err := servercert.ProxyCleartextSatisfiesRequireTLS(cfg)
		if err != nil {
			return fmt.Errorf("%s listener has no TLS and security.require_transport_tls is set: %w", name, err)
		}
		if ok {
			return nil
		}
		return fmt.Errorf("%s listener has no TLS but security.require_transport_tls is set: refusing to serve credentials/secrets in cleartext (enable tls or front it with a TLS-terminating proxy and unset the requirement)", name)
	}
	if err := check("HTTP", cfg.Server.HTTP); err != nil {
		return err
	}
	return check("gRPC", cfg.Server.GRPC)
}
