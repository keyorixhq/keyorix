package dynamic

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/dsn"
)

// dsnEchoCanary is a password planted in every malformed connection string below.
// A parse error that reaches a log, an API response or the audit trail must not
// carry it (DSN-ECHO-FAMILY-1; same class as FIX-DSN-ECHO-2 in internal/config).
const dsnEchoCanary = "p4ss-CANARY-7"

// malformedPostgresDSNs holds one string of each shape pgx rejects, each with the
// canary where a typo would put a password.
var malformedPostgresDSNs = map[string]string{
	"bad port":        "postgres://u:" + dsnEchoCanary + "@db.example:notaport/app",
	"bad URL escape":  "postgres://u:" + dsnEchoCanary + "@db.example/app%zz",
	"unknown scheme":  "mongodb://u:" + dsnEchoCanary + "@db.example/app",
	"stray quote":     "host='db.example password=" + dsnEchoCanary,
	"no at sign":      "postgres://u:" + dsnEchoCanary,
	"keyword no =":    "host=db.example " + dsnEchoCanary,
	"url bad percent": "postgres://u:" + dsnEchoCanary + "@db.example/app?sslmode=%zz",
}

func requireNoEcho(t *testing.T, err error, what string) {
	t.Helper()
	require.Error(t, err, what)
	require.NotContains(t, err.Error(), dsnEchoCanary, "%s: error text repeats the password", what)
	require.NotContains(t, err.Error(), "db.example", "%s: error text repeats the host", what)
}

func TestParsePostgresAdminDSN_ErrorNeverEchoesTheDSN(t *testing.T) {
	for name, bad := range malformedPostgresDSNs {
		t.Run(name, func(t *testing.T) {
			_, err := parsePostgresAdminDSN(bad)
			requireNoEcho(t, err, name)
		})
	}
}

func TestPostgresDSNOwnPassword_ErrorNeverEchoesTheDSN(t *testing.T) {
	for name, bad := range malformedPostgresDSNs {
		t.Run(name, func(t *testing.T) {
			_, err := postgresDSNOwnPassword(bad)
			if err == nil {
				t.Skipf("%s: the probe parse accepts this string", name)
			}
			requireNoEcho(t, err, name)
		})
	}
}

func TestParsePostgresRevokeDSN_ErrorNeverEchoesTheDSN(t *testing.T) {
	for name, bad := range malformedPostgresDSNs {
		t.Run(name, func(t *testing.T) {
			_, _, err := parsePostgresRevokeDSN(bad)
			requireNoEcho(t, err, name)
		})
	}
}

// A key outside the allow-list still becomes a ForbiddenOptionError that names
// the option and nothing else of the string (pgDisallowedKeyRE mapping).
func TestParsePostgresAdminDSN_ForbiddenOptionMappingSurvivesTheRedaction(t *testing.T) {
	_, err := parsePostgresAdminDSN("postgres://u:" + dsnEchoCanary + "@db.example/app?options=-c%20x")
	fe, ok := errors.AsType[*dsn.ForbiddenOptionError](err)
	require.True(t, ok, "want a ForbiddenOptionError, got %v", err)
	require.Equal(t, "postgres", fe.Backend)
	require.Equal(t, "options", fe.Option)
	requireNoEcho(t, err, "forbidden option")
}

// AdminDSNTransportWeakness answers nil for a DSN it cannot parse: it returns no
// error at all, so nothing of the string can leave through it. Pin (green on
// main).
func TestPostgresAdminDSNTransportWeakness_MalformedDSNReturnsNoErrorText(t *testing.T) {
	for name, bad := range malformedPostgresDSNs {
		require.Nil(t, (&PostgresEngine{}).AdminDSNTransportWeakness(bad), name)
	}
}
