package faultops

// Storage faults in PUT /api/v1/secrets/{id}/schedule answer 400 instead of an
// outage class (error-class survey on main; outside the default per-family
// sweep, run with KEYORIX_ERROR_CLASS_FULL=1).
func init() {
	registerErrorClassKnownOpen("REST PUT /api/v1/secrets/{id}/schedule", "*", "ORACLE-FAILOPEN-2 survey")
}
