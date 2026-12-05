// scim_token_strength.go -- #3397: refuse, at boot, a SCIM bearer token that is
// obviously not random. The token is operator-supplied (PATs and machine tokens
// are server-generated) and authorizes user provisioning and deprovisioning.
//
// Two layers, checked before any listener opens:
//   - the 20-byte floor (rules.ValidateSCIMTokenStrength): always refuses, as
//     it did before this check existed;
//   - the shape checks (rules.CheckSCIMTokenShape: repeated byte, too few
//     distinct bytes, placeholder or sample value, same value as another
//     configured secret): new, so they follow the ADR-112 upgrade grace like
//     the other secure-by-default refusals. A fresh install refuses; an
//     upgraded deployment (users, no adr112.scim_token_strength.enforced
//     marker) only warns, until a boot where the check did not have to be
//     softened writes the marker (recordADR112Markers). Any error deciding
//     the grace period fails closed.
//
// The router keeps its own floor check (server/http/router.go) for callers that
// build a router without this boot path.
package main

import (
	"sync/atomic"

	"github.com/keyorixhq/keyorix/internal/bootchecks"
	"github.com/keyorixhq/keyorix/internal/config"
)

// adr112SCIMTokenSoftened is set when enforceSCIMTokenStrength turned a refusal
// into a warning during this boot; recordADR112Markers then leaves the
// deployment in the grace period.
var adr112SCIMTokenSoftened atomic.Bool

// enforceSCIMTokenStrength applies the checks above to the configured SCIM
// token. Nothing is checked when SCIM is disabled or the token is unset (every
// SCIM request is then refused by the middleware).
//
// The checks themselves are bootchecks.SCIMTokenStrength, shared with
// `admin diagnose`; this wrapper supplies the grace decision and records a
// softened boot.
func enforceSCIMTokenStrength(cfg *config.Config) error {
	softened, err := bootchecks.SCIMTokenStrength(cfg, func() (bool, string) {
		st := inspectADR112State(cfg)
		return st.Grace(st.SCIMMarker)
	})
	if softened {
		adr112SCIMTokenSoftened.Store(true)
	}
	return err
}
