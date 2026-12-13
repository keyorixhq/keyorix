//go:build !nok8s

// kubernetes_egress_site_fuzz_test.go — V7-GAP-1: site-wiring parity for the
// Kubernetes dynamic-secret engine's explicit api_server (S22 in
// docs/security/egress-inventory.md), the site TestKubernetesEngine_DialGuard
// pins with a table.
//
// FuzzKubernetesAPIServerEgressParity dials literals through the transport
// newRealK8sMinter builds for an admin-supplied api_server, with the PRIVATE tier
// policy (loopback, RFC-1918, CGNAT, ULA and link-local all refused, in every
// encoding; public addresses, NAT64 of a public IPv4 included, permitted).
//
// FuzzKubernetesAPIServerResolverRebinding drives a hostname through the dialResolve
// seam with an answer that changes after the first call (DNS rebinding): the guard
// must decide from the first answer set alone, resolve once per dial, and refuse
// when ANY answer in it is private. Not verified here: a real DNS server, and the
// in-cluster mode, which is exempt by design (see newRealK8sMinterWith).
package dynamic

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/egressref"
)

// k8sAPIServerSiteDial builds the real minter for an explicit api_server under the
// default policy and returns its transport's DialContext. The guard captures
// dialResolve when the minter is built (production builds one per Issue/Revoke), so
// a resolver stub must be installed before this is called. A nil DialContext is
// replaced by what net/http dials with when none is set, so a missing guard shows
// as a BYPASS rather than a nil-func panic.
func k8sAPIServerSiteDial(tb testing.TB, ca string) egressref.DialFunc {
	tb.Helper()
	m, err := newRealK8sMinter(k8sConfig{
		Namespace:      "default",
		ServiceAccount: "sa",
		APIServer:      "https://k8s.example.test:6443",
		Token:          "admin-token",
		CACert:         ca,
	})
	if err != nil {
		tb.Fatalf("newRealK8sMinter: %v", err)
	}
	if d := m.hc.Transport.(*http.Transport).DialContext; d != nil {
		return d
	}
	return (&net.Dialer{}).DialContext
}

func FuzzKubernetesAPIServerEgressParity(f *testing.F) {
	_, _, ca := newCountingTLSServer(f)
	dial := k8sAPIServerSiteDial(f, ca)
	egressref.Run(f, "dynamic.kubernetes(api_server)", func() egressref.DialFunc { return dial }, egressref.PrivateTier)
}

func FuzzKubernetesAPIServerResolverRebinding(f *testing.F) {
	f.Add(byte(0), byte(8), byte(8), byte(8), byte(8), byte(0), byte(169), byte(254), byte(169), byte(254)) // public + IMDS
	f.Add(byte(0), byte(8), byte(8), byte(8), byte(8), byte(2), byte(169), byte(254), byte(169), byte(254)) // public + NAT64 IMDS
	f.Add(byte(0), byte(10), byte(96), byte(0), byte(1), byte(0), byte(8), byte(8), byte(8), byte(8))       // a cluster's private ClusterIP first
	f.Add(byte(0), byte(127), byte(0), byte(0), byte(1), byte(9), byte(1), byte(2), byte(3), byte(4))       // loopback + public IPv6
	f.Add(byte(2), byte(8), byte(8), byte(8), byte(8), byte(1), byte(8), byte(8), byte(4), byte(4))         // NAT64 public + mapped public: permitted

	_, _, ca := newCountingTLSServer(f)
	f.Fuzz(func(t *testing.T, k1, a1, b1, c1, d1, k2, a2, b2, c2, d2 byte) {
		first := egressref.Decode(k1, a1, b1, c1, d1)
		second := egressref.Decode(k2, a2, b2, c2, d2)

		orig := dialResolve
		defer func() { dialResolve = orig }()
		calls := 0
		dialResolve = func(_ context.Context, _ string) ([]net.IPAddr, error) {
			calls++
			if calls == 1 {
				// The first answer set carries BOTH decoded addresses: a mixed
				// public/private answer must be refused as a whole.
				return []net.IPAddr{{IP: first.IP}, {IP: second.IP}}, nil
			}
			return []net.IPAddr{{IP: egressref.Decode(0, 169, 254, 169, 254).IP}}, nil
		}

		egressref.CheckResolved(t, k8sAPIServerSiteDial(t, ca), "k8s.example.test",
			func() int { return calls }, []egressref.Addr{first, second}, egressref.PrivateTier)
	})
}
