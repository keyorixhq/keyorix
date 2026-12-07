package dynamic

import (
	"net"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// FuzzDSNHostsCoverDriverHosts is the differential oracle for the register-time
// SSRF check (core.validateAdminDSNHost -> dsn.ParseDSNHosts): for any admin_dsn
// string that a real driver parses, every TCP host that driver would dial must be
// among the hosts dsn.ParseDSNHosts returns. A host the driver dials but the
// parser did not return is a register-time validation bypass (REVIEW-COVERAGE-1
// found fifteen such shapes; dsn_differential_test.go pins them). It lives here,
// not in internal/core/dsn, because it links the drivers, and dsn's own fuzz
// binary must stay stdlib-only (TestDSNStaysALeaf).
//
// Drivers and how their dial targets are read:
//   - pgx (pgconn.ParseConfig): Config.Host plus every Fallbacks[].Host;
//   - go-sql-driver/mysql (mysql.ParseDSN): Config.Addr when Net is "tcp";
//   - mongo (connstring.Parse, mongodb:// only: mongodb+srv:// does DNS): Hosts.
//
// What it does NOT check: unix-socket targets (a path; the dial-time
// netutil.Dialer refuses them), driver defaults the string never names (pgx's
// localhost / socket dirs, mysql's 127.0.0.1:3306 for an empty address: the
// dial-time guard refuses loopback), PG* environment variables (cleared below)
// and service files, redis (go-redis parses with net/url, the same parser
// ParseDSNHostsFromURL uses first) and the Kubernetes JSON form (encoding/json on
// both sides). It does not check the reverse direction: an extra candidate is a
// safe failure.
func FuzzDSNHostsCoverDriverHosts(f *testing.F) {
	for _, s := range []string{
		"host=203.0.113.5 host=169.254.169.254 user=a",
		"host='169.254.169.254' user=a",
		"host = 169.254.169.254 user=a",
		`host=169.254.169.25\4 user=a`,
		"host=169.254.169.254 password=a://203.0.113.5",
		"host=h1,h2,h3 port=1,2,3",
		`host=0\ :`, // pgx host "0 :": the space survives SplitHostPort, the parser trims it
		"postgres://203.0.113.5/db?host=169.254.169.254",
		"postgres:///db?host=169.254.169.254",
		"postgres://%31%36%39.254.169.254/db",
		"postgres://203.0.113.5%2C169.254.169.254/db",
		"postgres://u@169.254.169.254,x@203.0.113.5/db",
		"postgres://203.0.113.5?a=b@169.254.169.254/db",
		"postgresql://u:p@[64:ff9b::a9fe:a9fe]:5432,10.0.0.1:5432/db?sslmode=disable",
		"postgres://[fe80::1%25eth0]:5432/db",
		"u:x@tcp(203.0.113.5:1)y@tcp(169.254.169.254:3306)/db",
		"admin:pass@tcp(db.internal:3306)/app",
		"admin:pass@(db.internal:3306)/app?tls=true",
		"mongodb://%31%36%39.254.169.254:27017/",
		"mongodb://u:p@h1:27017,h2:27017/db?replicaSet=rs0",
		"postgres://\f[]", // form feed before an empty bracket pair: guard and covered() must normalize alike
	} {
		f.Add(s)
	}
	for _, env := range []string{"PGHOST", "PGPORT", "PGSERVICE", "PGSERVICEFILE", "PGPASSFILE", "PGSSLMODE"} {
		f.Setenv(env, "")
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "service=") || strings.Contains(s, "servicefile=") || strings.Contains(s, "passfile=") ||
			strings.Contains(s, "sslrootcert=") || strings.Contains(s, "sslcert=") || strings.Contains(s, "sslkey=") {
			return // pgx would read local files; not a host-extraction question
		}
		got := dsn.ParseDSNHosts(s)
		covered := func(host string) bool {
			// Surrounding spaces: the parser trims them (SplitDSNHostList); a
			// resolver given " h" fails rather than dialing "h".
			// Same order as the guard in check() below: trim, strip brackets, trim. A
			// space-class byte before a bracket pair ("\f[]") must not hide the pair from
			// stripBrackets on this side only (fuzz-corpus#291).
			want := strings.TrimSpace(stripBrackets(strings.TrimSpace(host)))
			for _, g := range got {
				g = strings.TrimSpace(stripBrackets(strings.TrimSpace(g)))
				if g == want {
					return true
				}
				if h, _, err := net.SplitHostPort(want); err == nil && g == strings.TrimSpace(h) {
					return true // pgx keeps a key/value "host=h:5432" whole; the parser strips the port
				}
			}
			return false
		}
		check := func(driver, host string) {
			if strings.TrimSpace(host) == "" || strings.HasPrefix(host, "/") {
				return // whitespace-only (resolves to nothing) or a unix socket (refused at dial time)
			}
			if strings.ContainsAny(stripBrackets(strings.TrimSpace(host)), "[]") {
				// Brackets left after one layer is stripped (nested or unbalanced): the driver
				// resolves the name literally and never connects (TestPgxNeverDialsMalformedBracketHosts).
				return
			}
			if (host == "localhost" || host == "127.0.0.1") && !strings.Contains(s, host) {
				return // the driver's default (pgx localhost, mysql 127.0.0.1), not named by the string
			}
			if !covered(host) {
				t.Fatalf("%s dials %q for %q, but dsn.ParseDSNHosts returned %q", driver, host, s, got)
			}
		}

		if cfg, err := pgconn.ParseConfig(s); err == nil {
			check("pgx", cfg.Host)
			for _, fb := range cfg.Fallbacks {
				check("pgx fallback", fb.Host)
			}
		}
		if cfg, err := mysql.ParseDSN(s); err == nil && cfg.Net == "tcp" {
			// normalize() appends the default port with net.JoinHostPort, so an
			// address that is not host:port-shaped comes back as "<addr>:3306".
			host := strings.TrimSuffix(cfg.Addr, ":3306")
			if h, _, err := net.SplitHostPort(cfg.Addr); err == nil {
				host = h
			}
			check("go-sql-driver/mysql", host)
		}
		if strings.HasPrefix(s, "mongodb://") {
			if cs, err := connstring.Parse(s); err == nil {
				for _, h := range cs.Hosts {
					host := h
					if hh, _, err := net.SplitHostPort(h); err == nil {
						host = hh
					}
					if strings.Contains(host, ",") {
						// "%2C" decodes to one host name containing a comma (never an IP
						// literal); require every comma-separated part to be covered instead.
						for part := range strings.SplitSeq(host, ",") {
							check("mongo", part)
						}
						continue
					}
					check("mongo", host)
				}
			}
		}
	})
}

// stripBrackets removes ALL outer bracket pairs (e.g. "[[::1]]" → "::1").
// SplitDSNHostList now loop-strips brackets for the same reason: a
// double-bracket-wrapped literal would otherwise reach the validator as "[::1]"
// rather than "::1", causing net.LookupHost to fail and silently skipping the
// private-IP check. The oracle must use the same multi-level normalization so
// that covered("[[::1]]") and covered("::1") treat both as the same address.
func stripBrackets(h string) string {
	for len(h) > 1 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	return h
}
