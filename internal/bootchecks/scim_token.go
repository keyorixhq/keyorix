package bootchecks

import (
	"log"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
)

// SCIMTokenStrength applies #3397's checks to the configured SCIM token: the
// 20-byte floor (core.ValidateSCIMTokenStrength) always refuses; the shape
// checks (core.CheckSCIMTokenShape: repeated byte, too few distinct bytes,
// placeholder or sample value, same value as another configured secret) follow
// the ADR-112 upgrade grace like the other secure-by-default refusals.
// Nothing is checked when SCIM is disabled or the token is unset (every SCIM
// request is then refused by the middleware).
//
// grace is called only when a shape check fails; it reports whether the
// deployment is an upgrade inside the grace period, with the reason
// (upgradegrace.State.Grace on the SCIM marker). softened is true when the
// grace turned the refusal into a warning, so the server can leave the
// deployment in the grace period. The server's enforceSCIMTokenStrength and
// `admin diagnose` both call this.
func SCIMTokenStrength(cfg *config.Config, grace func() (bool, string)) (softened bool, err error) {
	if !cfg.SCIM.Enabled {
		return false, nil
	}
	token := cfg.SCIM.GetToken()
	if err := core.ValidateSCIMTokenStrength(token); err != nil {
		return false, err
	}
	others := cfg.ConfiguredSecretValues()
	delete(others, "KEYORIX_SCIM_TOKEN")
	err = core.CheckSCIMTokenShape(token, others)
	if err == nil {
		return false, nil
	}
	if ok, why := grace(); ok {
		log.Printf("WARNING: %v. ADR-112 grace period: %s, so this only warns for now. Replace the token; the first start with a token that passes ends the grace period for good, and from then on a weak SCIM token refuses to start.", err, why)
		return true, nil
	}
	return false, err
}
