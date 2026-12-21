package mcp

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// FuzzValidateKeyorixClientURLForms: oracle in egressref.FuzzHTTPSOrLoopbackHTTP.
func FuzzValidateKeyorixClientURLForms(f *testing.F) {
	egressref.FuzzHTTPSOrLoopbackHTTP(f, validateKeyorixClientURL, true)
}
