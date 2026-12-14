package faultops

import "testing"

// TestSSOSAMLBeginOpsFaultSweep drives the begin ops of ops_sso_saml_begin_test.go
// through every injected storage fault: no fault may leave a login-state row behind an
// error, or send the browser to the IdP with no row for the callback to consume.
func TestSSOSAMLBeginOpsFaultSweep(t *testing.T) {
	sweepOpsNoPartialCommit(t, restSSOBeginKey, restSAMLBeginKey)
}
