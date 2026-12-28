package netutil

import (
	"net"
	"strings"
)

// ParseHostIP parses host, as url.URL.Hostname returns it, as an IP literal. Unlike
// net.ParseIP it accepts an RFC 4007 zone ("fe80::1%eth0", written
// "[fe80::1%25eth0]" in a URL) and returns the address without the zone, so a
// zoned literal is classified by the address it names instead of being mistaken
// for a hostname. It returns nil when host is not an IP literal.
func ParseHostIP(host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	if addr, zone, ok := strings.Cut(host, "%"); ok && zone != "" && strings.Contains(addr, ":") {
		return net.ParseIP(addr)
	}
	return nil
}
