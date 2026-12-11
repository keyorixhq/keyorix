package auditverify

import (
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// #5285: verify-audit prints OpenPostgres's error, so the error must not repeat
// the DSN's user, host or password, whatever the driver put into its own text:
// a DSN pgx cannot parse, a server nobody listens on, a host name that does
// not resolve, and (with KEYORIX_TEST_PG_DSN) a password the server rejects.
func TestOpenPostgres_ErrorNeverRepeatsDSNParts(t *testing.T) {
	t.Parallel()
	const (
		user = "usermarker5285"
		pass = "pwmarker5285"
	)
	requireRedacted := func(t *testing.T, err error, want string, secrets ...string) {
		t.Helper()
		require.Error(t, err)
		require.Contains(t, err.Error(), "open postgres")
		require.Contains(t, err.Error(), want, "the reason class is lost")
		for _, s := range secrets {
			require.NotContains(t, err.Error(), s)
		}
	}
	cases := []struct {
		name, dsn, want string
		secrets         []string
	}{
		{"unparsable port", "postgres://" + user + ":" + pass + "@hostmarker5285:notaport/db", "the port is not a number", []string{user, pass, "hostmarker5285"}},
		{"no at sign", "postgres://" + user + ":" + pass + "/db", "invalid postgresql connection settings", []string{user, pass}},
		{"keyword form unterminated quote", "host=hostmarker5285 user=" + user + " password='" + pass, "keyword=value form", []string{user, pass, "hostmarker5285"}},
		{"connection refused", "postgres://" + user + ":" + pass + "@127.0.0.1:1/dbmarker5285?sslmode=disable&connect_timeout=2", "nothing accepted the connection", []string{user, pass, "127.0.0.1", "dbmarker5285"}},
		{"host does not resolve", "postgres://" + user + ":" + pass + "@hostmarker5285.invalid:5432/db?sslmode=disable&connect_timeout=2", "could not connect to postgres", []string{user, pass, "hostmarker5285"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db, err := OpenPostgres(c.dsn)
			require.Nil(t, db)
			requireRedacted(t, err, c.want, c.secrets...)
			if cc, perr := pgx.ParseConfig(c.dsn); perr == nil {
				db, err = OpenPostgresConfig(cc)
				require.Nil(t, db)
				requireRedacted(t, err, c.want, c.secrets...)
			}
		})
	}

	t.Run("password rejected", func(t *testing.T) {
		t.Parallel()
		dsn := os.Getenv("KEYORIX_TEST_PG_DSN")
		if dsn == "" {
			t.Skip("KEYORIX_TEST_PG_DSN not set")
		}
		// CI sets the DSN in keyword form ("host=... user=..."), which url.Parse
		// does not understand: rebuild a URL from the parsed settings.
		base, err := pgx.ParseConfig(dsn)
		require.NoError(t, err)
		sslmode := "disable"
		if base.TLSConfig != nil {
			sslmode = "require"
		}
		u := &url.URL{
			Scheme:   "postgres",
			User:     url.UserPassword(base.User, pass),
			Host:     net.JoinHostPort(base.Host, strconv.Itoa(int(base.Port))),
			Path:     "/" + base.Database,
			RawQuery: "sslmode=" + sslmode,
		}
		db, err := OpenPostgres(u.String())
		require.Nil(t, db)
		requireRedacted(t, err, "rejected the credentials", u.User.Username(), pass, u.Hostname())
		cc, err := pgx.ParseConfig(u.String())
		require.NoError(t, err)
		db, err = OpenPostgresConfig(cc)
		require.Nil(t, db)
		requireRedacted(t, err, "rejected the credentials", u.User.Username(), pass, u.Hostname())
	})
}
