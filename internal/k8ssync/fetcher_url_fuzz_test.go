package k8ssync

import (
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// FuzzValidateFetcherBaseURLForms: the per-request re-check (any loopback host), same oracle.
func FuzzValidateFetcherBaseURLForms(f *testing.F) {
	egressref.FuzzHTTPSOrLoopbackHTTP(f, validateFetcherBaseURL, true)
}
