package config

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// dsnParseLeakCases are connection strings pgx refuses to parse, each holding
// a secret pgx cannot recognise as a password (no '@' after it, or a parse
// error raised before the password is read). pgx quotes the whole string in its
// ParseConfigError and only redacts a userinfo password it can parse, so
// wrapping that error put the secret into config validation errors and logs
// (FuzzConfigLoadValidate, seed 2f2e3edaa9e90323).
//
// echo is a non-secret piece of the string that must not appear either: pgx
// redacts the password of the last two, but the error still quoted the rest of
// the DSN, and the next DSN shape its redaction misses would leak again.
var dsnParseLeakCases = []struct {
	name, dsn, secret, echo string
}{
	{"fuzz input: user:secret with no host", "postgres://0:cnryfuzz0123456789ab", "cnryfuzz0123456789ab", "postgres://0:"},
	{"password without @", "postgres://user:s3cretvalue", "s3cretvalue", "postgres://user:"},
	{"password with a bad port", "postgres://user:s3cretvalue@host:notaport/db", "s3cretvalue", "host:notaport"},
	{"keyword/value with a bad port", "host=h password=s3cretvalue port=bad", "s3cretvalue", "port=bad"},
}

func assertDSNParseErrorNoSecret(t *testing.T, err error, secret, echo string) {
	t.Helper()
	require.Error(t, err)
	for _, text := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err)} {
		require.NotContains(t, text, secret, "the DSN's secret is echoed in the error")
		require.NotContains(t, text, echo, "the DSN is echoed in the error")
		require.Contains(t, text, "storage.database", "the error must still name the setting")
	}
}

func TestResolvePostgresConnConfig_ParseErrorDoesNotEchoDSN(t *testing.T) {
	t.Setenv("KEYORIX_DB_PASSWORD", "")
	t.Setenv("KEYORIX_DB_PASSWORD_FILE", "")
	for _, tc := range dsnParseLeakCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolvePostgresConnConfig(&DatabaseConfig{DSN: tc.dsn})
			assertDSNParseErrorNoSecret(t, err, tc.secret, tc.echo)
		})
	}
}

// The second parse, in checkFinalPostgresTLS, re-reads the configured string on
// its own; it must not echo it either. It is called directly because
// ResolvePostgresConnConfig only reaches it with a string pgx already parsed.
func TestCheckFinalPostgresTLS_ParseErrorDoesNotEchoDSN(t *testing.T) {
	cc, err := pgx.ParseConfig(dsnNoPwKeyword)
	require.NoError(t, err)
	for _, tc := range dsnParseLeakCases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkFinalPostgresTLS(&DatabaseConfig{DSN: tc.dsn}, cc)
			assertDSNParseErrorNoSecret(t, err, tc.secret, tc.echo)
		})
	}
}
