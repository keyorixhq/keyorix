package faultops

// A storage fault on the secret ACL read answers 403 / PermissionDenied instead
// of an outage class (error-class survey on main).
func init() {
	registerErrorClassKnownOpen("*", "GetSecretACL", "ORACLE-FAILOPEN-2 survey")
}
