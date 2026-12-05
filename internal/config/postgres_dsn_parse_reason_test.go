package config

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// Each string pgx refuses gets its specific reason, not the generic fallback,
// so a pgx upgrade that rewords one of its messages turns the matching row red
// here. pgx.ParseConfig is called directly: ResolvePostgresConnConfig runs
// ValidateDatabaseTLS first, whose own reader refuses some of these earlier.
func TestPostgresDSNParseReason_NamesTheProblem(t *testing.T) {
	t.Setenv("PGSERVICEFILE", "")
	t.Setenv("PGSERVICE", "")
	for _, tc := range []struct{ dsn, want string }{
		{"postgres://0:cnryfuzz0123456789ab", "the port is not a number"},
		{"postgres://user:s3cretvalue@host:notaport/db", "the port is not a number"},
		{"host=h password=s3cretvalue port=bad", "the port is not a number"},
		{"host=h1,h2,h3 port=1,2", "the number of ports does not match the number of hosts"},
		{"host=h connect_timeout=s3cretvalue", "connect_timeout is not a valid number"},
		{"host=h sslcertmode=s3cretvalue", "sslcertmode has an unknown value"},
		{"host=h sslmode=s3cretvalue", "the TLS settings (sslmode, sslrootcert, sslcert, sslkey) cannot be used"},
		{"host=h service=s3cretvalue", "the service file or service name cannot be read"},
		{"host=h target_session_attrs=s3cretvalue", "target_session_attrs has an unknown value"},
		{"host=h min_protocol_version=3.2 max_protocol_version=3.0", "min_protocol_version is greater than max_protocol_version"},
		{"host=h min_protocol_version=s3cretvalue", "min_protocol_version has an unknown value"},
		{"host=h max_protocol_version=s3cretvalue", "max_protocol_version has an unknown value"},
		{"host=h channel_binding=s3cretvalue", "channel_binding has an unknown value"},
		{"host=h require_auth=s3cretvalue", "require_auth has an unknown value"},
		{"host=h statement_cache_capacity=s3cretvalue", "statement_cache_capacity is not a valid number"},
		{"host=h description_cache_capacity=s3cretvalue", "description_cache_capacity is not a valid number"},
		{"host=h default_query_exec_mode=s3cretvalue", "default_query_exec_mode has an unknown value"},
		{"postgres://h/db\x00s3cretvalue", "the URL form could not be parsed: it contains a NUL byte"},
		{"postgres://u:s3cretvalue@[::1/db", "the URL form could not be parsed: an IPv6 host address is malformed"},
		{"postgres://u:s3cretvalue@[::1]x/db", "the URL form could not be parsed: an unexpected character in the URL"},
		{"postgres://h/db?s3cretvalue", "the URL form could not be parsed: a URL query parameter is malformed"},
		{"postgres://u:s3cret%zzvalue@h/db", "the URL form could not be parsed: a percent-encoded sequence is invalid"},
		{"postgres://u:s3cret value@h/db", "the URL form could not be parsed: a URL part contains a space (write it as %20)"},
		{"host=h s3cretvalue port=5432", "the keyword=value form could not be parsed: a keyword has no '=' after it"},
		{"host=h password='s3cretvalue", "the keyword=value form could not be parsed: a quoted value is not terminated"},
		{"host=h =s3cretvalue", "the keyword=value form could not be parsed: a keyword or value is malformed"},
	} {
		t.Run(tc.dsn, func(t *testing.T) {
			_, perr := pgx.ParseConfig(tc.dsn)
			require.Error(t, perr)
			err := postgresDSNParseError(&DatabaseConfig{DSN: tc.dsn}, perr)
			require.Contains(t, err.Error(), "storage.database.dsn: invalid PostgreSQL connection settings: "+tc.want)
			require.NotContains(t, err.Error(), "s3cret")
			require.NotContains(t, err.Error(), "cnryfuzz")
		})
	}
	require.Equal(t, "the connection string could not be parsed", postgresDSNParseReason(errors.New("not from pgx")))
}

// The field form names storage.database (no dsn is set) and, end to end,
// carries the reason for the fuzz input.
func TestPostgresDSNParseError_SettingName(t *testing.T) {
	t.Setenv("KEYORIX_DB_PASSWORD", "")
	t.Setenv("KEYORIX_DB_PASSWORD_FILE", "")
	_, err := ResolvePostgresConnConfig(&DatabaseConfig{DSN: "postgres://0:cnryfuzz0123456789ab"})
	require.EqualError(t, err, "storage.database.dsn: invalid PostgreSQL connection settings: the port is not a number "+
		"(the connection string is not repeated here because it can contain the password)")
	_, err = ResolvePostgresConnConfig(&DatabaseConfig{Host: "h", Port: "notaport", Name: "k", User: "k", SSLMode: "disable"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "storage.database: invalid PostgreSQL connection settings: the port is not a number")
}
