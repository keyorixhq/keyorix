package oidcverify

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// S11 (docs/security/egress-inventory.md): jwks_uri scheme check. The dial itself is held to
// the link-local tier by FuzzJWKSTransportEgressParity; this pins the URL-text side.
func TestValidateJWKSScheme_HostileURLForms(t *testing.T) {
	egressref.CheckHTTPSOrLoopbackHTTP(t, "oidcverify.validateJWKSScheme", validateJWKSScheme)
}

// validateJWKSScheme checks the scheme only, so a host-less https URL passes construction.
// That is only acceptable if the request then dies before any dial: the effect is asserted
// (zero dial attempts through the client NewHTTPJWKSResolver builds), not the validator's
// return value. HARDENING at most: an explicit host check would fail it at config load.
func TestJWKSResolver_HostlessHTTPSNeverDials(t *testing.T) {
	for _, f := range egressref.EmptyHostHTTPS {
		t.Run(f.Name, func(t *testing.T) {
			r, err := NewHTTPJWKSResolver(map[string]string{"i": f.URL})
			if err != nil {
				return // refused at construction: the stronger outcome
			}
			var dials atomic.Int32
			r.clients["i"].Transport = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, net.ErrClosed
			}}
			if _, _, err := r.fetch(context.Background(), "i", f.URL); err == nil {
				t.Fatalf("fetch of %q succeeded", f.URL)
			}
			if n := dials.Load(); n != 0 {
				t.Fatalf("fetch of %q attempted %d dial(s); a host-less URL must fail before any dial", f.URL, n)
			}
		})
	}
}
