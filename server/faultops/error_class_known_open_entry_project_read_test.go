package faultops

// A storage fault on the project read answers 403 ProjectMFARequired on the
// secret routes instead of an outage class (error-class survey on main).
func init() {
	registerErrorClassKnownOpen("*", "GetProject", "#5787")
}
