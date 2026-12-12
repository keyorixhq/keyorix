package dsn

import (
	"errors"
	"net"
	"strings"
)

// ErrNoHost is the refusal for a postgres or mysql admin_dsn that names no host.
var ErrNoHost = errors.New("admin_dsn names no host: give the database host (host:port), or a unix socket path where the server supports one")

// CheckNamesHost refuses a postgres or mysql admin_dsn that names no host
// ("u:p@tcp()/db", "u:p@/db", "postgres:///db", "dbname=x user=y"). The drivers fill
// in the local host for it and netutil.Dialer refuses to dial that, so such a config
// is saved but can never issue (DSN-SAVE-TAILS-2). Other backends return nil.
//
// A host is a candidate of ParseDSNHosts that is not empty once an optional port and
// the bracket, space and quote characters are removed (the same test as
// netutil.ValidateAdminDSNSingleHost's empty-host refusal). A unix socket path is a
// host here ("u:p@unix(/run/mysqld/mysqld.sock)/db", "host=/var/run/postgresql").
// ParseDSNHosts is over-inclusive on purpose (a missing host would be an SSRF
// bypass), so a hostless DSN carrying a spurious candidate is not caught: this
// check can only refuse a DSN that really names no host, never a valid one.
// The error never carries the DSN.
func CheckNamesHost(backendType, adminDSN string) error {
	if backendType != "postgres" && backendType != "mysql" {
		return nil
	}
	for _, h := range ParseDSNHosts(adminDSN) {
		if hp, _, err := net.SplitHostPort(h); err == nil {
			h = hp
		}
		if strings.Trim(h, "[] \t'\"") != "" {
			return nil
		}
	}
	return ErrNoHost
}
