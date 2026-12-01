package localca

import (
	"net"
	"strings"
)

// Names is a validated list of the names clients type: DNS names and IP
// literals. The zero value is empty and every template refuses it.
type Names struct {
	dns []string
	ips []net.IP
}

// DNS returns a copy of the DNS names.
func (n Names) DNS() []string { return append([]string(nil), n.dns...) }

// IPs returns a copy of the IP addresses.
func (n Names) IPs() []net.IP {
	out := make([]net.IP, len(n.ips))
	for i, ip := range n.ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

// ParseNames classifies raw into DNS names and IP literals.
func ParseNames(raw []string) (Names, error) {
	var n Names
	for _, r := range raw {
		s := strings.ToLower(strings.TrimSpace(r))
		if ip := net.ParseIP(s); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			n.ips = append(n.ips, ip)
			continue
		}
		n.dns = append(n.dns, s)
	}
	return n, nil
}
