package notary

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// FuzzValidateTSAURLForms: oracle in egressref.FuzzHTTPSOrLoopbackHTTP. Does NOT verify the
// dial (S06 has none: scheme-only guard) or that the TSA is trustworthy.
func FuzzValidateTSAURLForms(f *testing.F) {
	egressref.FuzzHTTPSOrLoopbackHTTP(f, validateTSAURL, true)
}
