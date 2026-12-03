package localca

import (
	"crypto/x509"
	"net"
)

// constraintSets returns the permitted subtrees for names: each configured DNS
// name plus localhost, each IP as a /32 or /128 plus 127.0.0.1/32 and ::1/128.
//
// Loopback is always included for two reasons. The ADR serves loopback on every
// leaf, and Go (like RFC 5280) applies a constraint of one type only when the
// CA lists at least one subtree of that type: an issuer constrained to DNS names
// alone would leave IP SANs unconstrained, so each of the two types must always
// have a non-empty list.
//
// X.509 has no narrower DNS form than a name: a dNSName constraint "a.example"
// also matches "b.a.example". The leaf SANs, not the constraint, stay exact
// (ADR-126 2.3).
func (n Names) constraintSets() (dns []string, ranges []*net.IPNet) {
	dns, ips := n.withLoopback()
	for _, ip := range ips {
		bits := 128
		if v4 := ip.To4(); v4 != nil {
			ip, bits = v4, 32
		}
		ranges = append(ranges, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return dns, ranges
}

// applyConstraints sets the critical permitted-subtree name constraints on a
// CA template. Nothing is excluded explicitly: "permitted" with exact names is
// the whole rule (ADR-126 decision 9).
func applyConstraints(t *x509.Certificate, n Names) {
	dns, ranges := n.constraintSets()
	t.PermittedDNSDomainsCritical = true
	t.PermittedDNSDomains = dns
	t.PermittedIPRanges = ranges
}
