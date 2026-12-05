// cleartext_rule.go -- ADR-126 2.7 and 2.8 (PR-6): a listener without TLS on an
// address other than loopback refuses to start unless server.certificates.source
// is proxy (answer adr126-dev-cleartext-lan a: --dev configs included), and a
// non-loopback bind whose server.certificates.names are loopback-only is refused
// in every mode. Replaces "warn unless security.require_transport_tls" for those
// listeners; checkTransportTLSPosture keeps refusing any cleartext listener when
// require_transport_tls is set.
//
// Upgrade grace (answer adr126-cleartext-upgrade-grace a): the cleartext refusal
// is new, so it follows the ADR-112 pattern of scim_token_strength.go. A fresh
// install refuses from its first start. An upgraded deployment (users, no
// adr126.cleartext_rule.enforced marker) is warned on every start and posture
// reports a deviation, until a start that served no cleartext on the network
// writes the marker (recordADR112Markers), or until this binary is release
// servercert.CleartextGraceEndsRelease (N+2) or later, which refuses whatever
// the database says. A build without a release version is enforced. Any error
// deciding the grace period fails closed (inspectADR112State).
//
// The names refusal has no grace period: server.certificates is new in the same
// release, so no existing config can have it.
package main

import (
	"log"
	"sync/atomic"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/version"
)

// cleartextRuleSoftened is set when enforceCleartextRule turned a refusal into a
// warning during this boot; recordADR112Markers then leaves the deployment in
// the grace period.
var cleartextRuleSoftened atomic.Bool

// cleartextBuildVersion is the release this binary is; replaced in tests.
var cleartextBuildVersion = func() string { return version.Version }

// enforceCleartextRule applies the rules above. It runs before any listener
// binds.
func enforceCleartextRule(cfg *config.Config) error {
	v := servercert.JudgeCleartextRule(cfg, cleartextBuildVersion(), func() (bool, string) {
		st := inspectADR112State(cfg)
		return st.Grace(st.CleartextMarker)
	})
	if v.Info != "" {
		log.Print("INFO: " + v.Info)
	}
	if v.Softened {
		cleartextRuleSoftened.Store(true)
		log.Print("WARNING: " + v.Warning)
	}
	return v.Refusal
}
