package netutil

// The dynamic-secrets admin_dsn private-host guard, moved from internal/core
// (dynamic_secrets.go) with identical behaviour (SEP S-g1-05) so it sits with the
// other egress checks and is fuzzed here (admindsn_host_fuzz_test.go,
// admindsn_ssrf_differential_fuzz_test.go). internal/core calls it with the hosts
// dsn.ParseDSNHosts extracts when an admin_dsn is saved and the operator has not
// allowed private-network targets; the dial-time guard (Dialer, Guard) still checks
// every address actually dialled. Host extraction stays in internal/core/dsn so this
// package keeps importing nothing from the module (growth guard: dsn's dependents).

import (
	"fmt"
	"net"
	"strings"
)

// AdminDSNPrivateTargetSetting is the server setting that allows private-network
// dynamic-secret targets. It is named in the refusal so the operator knows what to change.
const AdminDSNPrivateTargetSetting = "dynamic_secrets.insecure_allow_private_network_dynamic_secret_targets"

// AdminDSNHostRefusedError is the egress/private-network policy refusing a
// dynamic-secret admin_dsn host. It is a deliberate, client-safe outcome (the API shows
// ClientMessage), unlike the driver or storage errors that share the create path, which
// stay masked.
type AdminDSNHostRefusedError struct {
	Host       string // the host as written in the caller's own DSN
	ResolvedTo string // the private address a hostname resolved to; server log only
}

// Error is the full text for the server log, including the resolved address.
func (e *AdminDSNHostRefusedError) Error() string {
	if e.ResolvedTo != "" {
		return fmt.Sprintf("admin_dsn host %q resolves to private or link-local address %s; "+
			"set %s: true to allow private-network backends", e.Host, e.ResolvedTo, AdminDSNPrivateTargetSetting)
	}
	return fmt.Sprintf("admin_dsn host %q is a private or link-local address; "+
		"set %s: true to allow private-network backends", e.Host, AdminDSNPrivateTargetSetting)
}

// ClientMessage is what the API caller sees: what was refused and which setting allows it.
// It names only the host the caller wrote themselves; it never carries the address the
// server's resolver returned (a hostname probe must not map the internal network) or
// anything else from the DSN (userinfo, password, database name).
func (e *AdminDSNHostRefusedError) ClientMessage() string {
	host := e.Host
	if len(host) > 100 {
		host = host[:100] + "..."
	}
	what := "is a private or link-local address"
	if e.ResolvedTo != "" {
		what = "resolves to a private or link-local address"
	}
	return fmt.Sprintf("the admin_dsn host %q %s, which the server's egress policy refuses. "+
		"A server operator can allow private-network dynamic-secret targets by setting %s: true",
		host, what, AdminDSNPrivateTargetSetting)
}

// ValidateAdminDSNHosts rejects an admin DSN whose hosts, as dsn.ParseDSNHosts
// extracts them, include a private or link-local address. This prevents an
// internal operator from using Keyorix as an SSRF proxy against other services on
// the same private network (including the cloud IMDS endpoint).
//
// PostgreSQL's multi-host DSN syntax (host=h1,h2,h3 in key-value form, or
// h1:5432,h2:5432,h3:5432 in URL form) names several failover hosts, any of
// which pgconn may actually dial (internal/dynamic/postgres.go's
// dialPostgres); every one of them is checked here, not just the first. No
// hosts (an unrecognised format) passes.
func ValidateAdminDSNHosts(hosts []string) error {
	for _, host := range hosts {
		if err := ValidateAdminDSNSingleHost(host); err != nil {
			return err
		}
	}
	return nil
}

// emptyAdminDSNHost reports whether host, as dsn.ParseDSNHosts returns it, is
// empty once an optional port, brackets and spaces are removed.
func emptyAdminDSNHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[] \t") == ""
}

// ValidateAdminDSNSingleHost applies ValidateAdminDSNHosts's check to one
// already-extracted host. Literal IPs are checked directly; hostnames are
// resolved and each returned address is checked. If the hostname cannot be
// resolved (e.g. the target is in a network segment not reachable from
// Keyorix at config-register time), the check is skipped for THIS host only —
// the connection will fail at issue time regardless.
func ValidateAdminDSNSingleHost(host string) error {
	// An empty host ("[]:3306", ":3306", "[]") names no target: the drivers fill in
	// the local host and netutil.Dialer refuses to dial it (NOV-3 P04). Refuse it
	// here too, instead of skipping it as unresolvable.
	if emptyAdminDSNHost(host) {
		return &AdminDSNHostRefusedError{Host: host}
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsPrivateOrLinkLocal(ip) {
			return &AdminDSNHostRefusedError{Host: host}
		}
		return nil
	}
	// net.ParseIP does not accept RFC 4007 zone-ID syntax (e.g. "fe80::1%eth0"), so a
	// zone-qualified link-local IPv6 literal isn't recognised as a literal IP above and
	// would otherwise fall straight through to net.LookupHost — which errors on a
	// zone-qualified address (it isn't a valid DNS query), landing in the "unresolvable,
	// skip validation" branch below and silently bypassing the blocklist for exactly the
	// fe80::/10 addresses it names. Strip the zone and retry as a literal IP first.
	if zoneHost, _, hasZone := strings.Cut(host, "%"); hasZone {
		if ip := net.ParseIP(zoneHost); ip != nil {
			if IsPrivateOrLinkLocal(ip) {
				return fmt.Errorf("admin_dsn host %q is a private or link-local address; "+
					"set dynamic_secrets.insecure_allow_private_network_dynamic_secret_targets: true to allow private-network backends", host)
			}
			return nil
		}
	}
	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil // unresolvable at register time — actual connection fails at issue time
	}
	for _, addr := range addrs {
		if ip := net.ParseIP(addr); ip != nil && IsPrivateOrLinkLocal(ip) {
			return &AdminDSNHostRefusedError{Host: host, ResolvedTo: addr}
		}
	}
	return nil
}
