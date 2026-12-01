package localca

import (
	"net"
	"net/netip"
	"strings"
)

// MaxNames bounds the configured name list; a certificate with hundreds of
// SANs is a mistake, not a deployment.
const MaxNames = 32

// Names is a validated, canonical list of the names clients type: DNS names
// (lower case, no wildcard, no suffix form) and IP literals. The zero value is
// empty and every template refuses it.
type Names struct {
	dns []string
	ips []net.IP
}

// DNS returns a copy of the DNS names.
func (n Names) DNS() []string { return append([]string(nil), n.dns...) }

// IPs returns a copy of the IP addresses (IPv4 as 4 bytes).
func (n Names) IPs() []net.IP {
	out := make([]net.IP, len(n.ips))
	for i, ip := range n.ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

// All returns every name as text, DNS names first.
func (n Names) All() []string {
	out := n.DNS()
	for _, ip := range n.ips {
		out = append(out, ip.String())
	}
	return out
}

// LoopbackOnly reports whether every name is a loopback name.
func (n Names) LoopbackOnly() bool {
	for _, d := range n.dns {
		if d != "localhost" {
			return false
		}
	}
	for _, ip := range n.ips {
		if !ip.IsLoopback() {
			return false
		}
	}
	return true
}

// ParseNames validates raw and returns it in canonical form (trimmed, lower
// case, duplicates dropped, order kept).
//
// Refused, each with its own Problem and a plain-words Detail:
//   - an empty list (ProblemNamesEmpty), or more than MaxNames;
//   - a wildcard or suffix form: "*", "*.example.com", ".example.com"
//     (ProblemNameWildcard): ADR-126 decision 9 allows exact names only, and an
//     X.509 dNSName constraint already covers subdomains, so anything broader
//     would widen what the CA can sign for;
//   - anything that is not a plain host name or IP literal: empty labels, a
//     trailing dot, non-ASCII (IDNA is rejected, not normalised), underscores,
//     a numeric last label (ambiguous with an address), IP with a zone or
//     prefix length, the unspecified, multicast and broadcast addresses
//     (ProblemNameInvalid);
//   - loopback names listed next to real names (ProblemNameLoopbackMixed):
//     localhost, 127.0.0.1 and ::1 are always added to the constraints and
//     SANs by the templates, so a list mixing them is ambiguous about what the
//     operator meant. A loopback-only list is valid ("only from this machine").
func ParseNames(raw []string) (Names, error) {
	if len(raw) == 0 {
		return Names{}, newError(ProblemNamesEmpty, nil, nil,
			"no server names are configured: list at least one DNS name or IP address clients will use, or only localhost for this machine")
	}
	if len(raw) > MaxNames {
		return Names{}, newError(ProblemNamesTooMany, nil, nil,
			"%d server names are configured; at most %d are allowed", len(raw), MaxNames)
	}
	var n Names
	var loopback, real []string
	seen := map[string]bool{}
	for _, r := range raw {
		s := strings.ToLower(strings.TrimSpace(r))
		if err := checkNotWildcard(r, s); err != nil {
			return Names{}, err
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		if looksLikeIP(s) {
			ip, err := parseIP(r, s)
			if err != nil {
				return Names{}, err
			}
			if ip.IsLoopback() {
				loopback = append(loopback, s)
			} else {
				real = append(real, s)
			}
			n.ips = append(n.ips, ip)
			continue
		}
		if err := checkDNSName(r, s); err != nil {
			return Names{}, err
		}
		if s == "localhost" {
			loopback = append(loopback, s)
		} else {
			real = append(real, s)
		}
		n.dns = append(n.dns, s)
	}
	if len(loopback) > 0 && len(real) > 0 {
		return Names{}, newError(ProblemNameLoopbackMixed, nil, loopback,
			"loopback names (%s) are listed next to real names (%s): localhost, 127.0.0.1 and ::1 are always included automatically, so remove them from the list, or list only loopback names for a machine-local server",
			strings.Join(loopback, ", "), strings.Join(real, ", "))
	}
	return n, nil
}

func checkNotWildcard(orig, s string) error {
	if strings.Contains(s, "*") || strings.HasPrefix(s, ".") {
		return newError(ProblemNameWildcard, nil, []string{orig},
			"%q is a wildcard or suffix name: the private CA issues only for the exact names you list (a name constraint also covers its subdomains), so list each name",
			orig)
	}
	return nil
}

// looksLikeIP is true for anything that must be judged as an address: it holds
// a colon, or consists only of digits and dots.
func looksLikeIP(s string) bool {
	if strings.Contains(s, ":") {
		return true
	}
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func parseIP(orig, s string) (net.IP, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return nil, newError(ProblemNameInvalid, err, []string{orig},
			"%q is not a plain IP address (no prefix length, no zone, no leading zeros)", orig)
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return nil, newError(ProblemNameInvalid, nil, []string{orig},
			"%q is not an address a client can connect to (unspecified, multicast or broadcast)", orig)
	}
	if a.Is4() {
		b := a.As4()
		return net.IP(b[:]), nil
	}
	b := a.As16()
	return net.IP(b[:]), nil
}

func checkDNSName(orig, s string) error {
	bad := func(why string) error {
		return newError(ProblemNameInvalid, nil, []string{orig}, "%q is not a valid server name: %s", orig, why)
	}
	switch {
	case s == "":
		return bad("it is empty")
	case len(s) > 253:
		return bad("it is longer than 253 characters")
	case strings.HasSuffix(s, "."):
		return bad("remove the trailing dot")
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		switch {
		case l == "":
			return bad("it has an empty label")
		case len(l) > 63:
			return bad("a label is longer than 63 characters")
		case l[0] == '-' || l[len(l)-1] == '-':
			return bad("a label starts or ends with a hyphen")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return bad("only ASCII letters, digits and hyphens are allowed (write an internationalised name in its xn-- form)")
			}
		}
	}
	last := labels[len(labels)-1]
	if last[0] >= '0' && last[0] <= '9' {
		allDigits := true
		for i := 0; i < len(last); i++ {
			if last[i] < '0' || last[i] > '9' {
				allDigits = false
			}
		}
		if allDigits {
			return bad("the last label is numeric, which is ambiguous with an IP address")
		}
	}
	return nil
}
