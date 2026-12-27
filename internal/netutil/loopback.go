package netutil

import (
	"net"
	"strings"
)

// IsLoopbackHost reports whether host names the local machine: "localhost",
// compared case-insensitively as DNS names are, or an IP literal for which
// net.IP.IsLoopback is true (all of 127.0.0.0/8, ::1 and the IPv4-mapped forms
// of 127.0.0.0/8). It is the single answer to "may this URL or listener use
// plaintext because it never leaves the host"; every outbound-URL TLS check and
// the listener posture checks call it instead of keeping a local copy
// (INV-NETUTIL-loopback-host-single-source).
//
// host must be a bare host as url.URL.Hostname returns it. A bracketed IPv6
// literal ("[::1]"), a host:port pair and the fully qualified "localhost." are
// not loopback here: none of the copies this function replaced accepted them,
// and a caller holding one must strip it first. No DNS lookup is made, so any
// other name is false.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
