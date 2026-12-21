package oidcverify

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// FuzzValidateJWKSSchemeForms: oracle in egressref.FuzzHTTPSOrLoopbackHTTP, host-less case
// excluded (validateJWKSScheme is scheme-only; see TestJWKSResolver_HostlessHTTPSNeverDials).
func FuzzValidateJWKSSchemeForms(f *testing.F) {
	egressref.FuzzHTTPSOrLoopbackHTTP(f, validateJWKSScheme, false)
}
