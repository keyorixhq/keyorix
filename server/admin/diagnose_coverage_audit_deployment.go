package admin

// wireAuditDeployment mints the audit deployment id on the first start after
// the upgrade (writes the row, the marker event and re-signed artifacts);
// `admin audit verify` reports the binding.
func init() { registerCoreWiring("wireAuditDeployment") }
