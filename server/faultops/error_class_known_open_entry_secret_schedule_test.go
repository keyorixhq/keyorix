package faultops

// Storage faults in PUT /api/v1/secrets/{id}/schedule answer 400 instead of an
// outage class (error-class survey on main; outside the default per-family
// sweep, run with KEYORIX_ERROR_CLASS_FULL=1, so this row's stale check does
// not run in CI). The "*" covers faulted methods only: it never matches the
// request-class keys (mode:no-credential, mode:no-privilege) of this route.
func init() {
	registerErrorClassKnownOpen("REST PUT /api/v1/secrets/{id}/schedule", "*", "#5789")
}
