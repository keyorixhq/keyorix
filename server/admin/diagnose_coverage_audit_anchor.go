package admin

// wireAuditAnchorPublication publishes the catch-up anchor and writes the
// marker event (writes); `admin validate --posture` reports whether the
// directory can be read.
func init() { registerCoreWiring("wireAuditAnchorPublication") }
