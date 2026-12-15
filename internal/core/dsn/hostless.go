package dsn

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
)

// ErrNoHost is the refusal for a postgres or mysql admin_dsn that names no host.
var ErrNoHost = errors.New("admin_dsn names no host: give the database host (host:port), or a unix socket path where the server supports one")

// CheckNamesHost refuses a postgres, mysql, redis or mongodb admin_dsn that names no
// host ("u:p@tcp()/db", "u:p@/db", "postgres:///db", "dbname=x user=y", "redis://",
// "mongodb:///db"). The drivers fill in the local host for it and netutil.Dialer
// refuses to dial that, so such a config is saved but can never issue
// (DSN-SAVE-TAILS-2, redis and mongodb DSN-SAVE-TAILS-1). Other backends (cloud
// roles, kubernetes) take no host in the DSN and return nil.
//
// A host is a candidate that is not empty once an optional port and the bracket,
// space and quote characters are removed (the same test as
// netutil.ValidateAdminDSNSingleHost's empty-host refusal). A unix socket path is a
// host here ("u:p@unix(/run/mysqld/mysqld.sock)/db", "host=/var/run/postgresql").
//
// Candidates come from the position the driver reads the host from, so text
// elsewhere cannot supply one: for mysql the net(addr) part of the driver's own
// split; for a postgres key/value string the host= and hostaddr= values (a value
// that is not a host, like "dbname=x" in "host= dbname=x", where libpq reads
// the next pair as the value, does not count). A postgres URL, and a string the
// tokenizer cannot read in full, keep using ParseDSNHosts, which is over-inclusive
// on purpose (a missing host would be an SSRF bypass): this check refuses only a
// DSN that really names no host and never a valid one. The error never carries
// the DSN.
func CheckNamesHost(backendType, adminDSN string) error {
	var hosts []string
	switch backendType {
	case "postgres":
		hosts = postgresHostCandidates(adminDSN)
	case "mysql":
		hosts = mysqlHostCandidates(adminDSN)
	case "redis":
		hosts = urlHostCandidates(adminDSN, "redis", "rediss")
	case "mongodb":
		hosts = urlHostCandidates(adminDSN, "mongodb", "mongodb+srv")
	default:
		return nil
	}
	for _, h := range hosts {
		if hp, _, err := net.SplitHostPort(h); err == nil {
			h = hp
		}
		if strings.Trim(h, "[] \t'\"") != "" {
			return nil
		}
	}
	return ErrNoHost
}

// urlHostCandidates is the host list of a redis or mongodb URL admin_dsn: the
// authority host field, which go-redis (ParseURL) and the mongodb driver both read
// the address from ("redis://", "redis://:6379", "mongodb:///db" name none; the
// libraries then default to localhost, which the dialer refuses). A DSN that does not
// parse as a URL or has another scheme (redis unix://, which connect refuses on its
// own) is not this refusal's to make: it returns a placeholder candidate so that
// CheckNamesHost stays silent and the existing refusal speaks.
func urlHostCandidates(adminDSN string, schemes ...string) []string {
	u, err := url.Parse(adminDSN)
	if err != nil || !slices.Contains(schemes, strings.ToLower(u.Scheme)) {
		return []string{"-"}
	}
	return SplitDSNHostList(u.Host)
}

// postgresHostCandidates is the host candidates of a postgres admin_dsn: for a
// libpq key/value string only the host= and hostaddr= values (pgx treats every
// string without a postgres:// or postgresql:// prefix as key/value, whatever
// "://" or "@tcp(" it contains), otherwise ParseDSNHosts.
func postgresHostCandidates(adminDSN string) []string {
	if strings.HasPrefix(adminDSN, "postgres://") || strings.HasPrefix(adminDSN, "postgresql://") {
		return ParseDSNHosts(adminDSN)
	}
	pairs, ok := keywordValuePairsStrict(adminDSN)
	if !ok {
		return ParseDSNHosts(adminDSN)
	}
	var out []string
	for _, kv := range pairs {
		if kv[0] != "host" && kv[0] != "hostaddr" {
			continue
		}
		for _, h := range SplitDSNHostList(kv[1]) {
			// A host name or address has no '='; a socket path may (it starts
			// with '/', or '@' for an abstract socket).
			if strings.Contains(h, "=") && !strings.HasPrefix(h, "/") && !strings.HasPrefix(h, "@") {
				continue
			}
			out = append(out, h)
		}
	}
	return out
}

// mysqlHostCandidates is the address go-sql-driver/mysql's ParseDSN reads (see
// mysqlDriverHost). A DSN with no '/' is one the driver refuses; it is left to
// ParseDSNHosts so that refusal is not replaced by this one.
func mysqlHostCandidates(adminDSN string) []string {
	if !strings.Contains(adminDSN, "/") {
		return ParseDSNHosts(adminDSN)
	}
	return []string{mysqlDriverHost(adminDSN)}
}
