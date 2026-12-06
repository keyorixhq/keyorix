package rotation

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// dsnEchoCanary is a password planted in every malformed connection string
// below; a parse error that reaches a log, an API response or the audit trail
// must not carry it (DSN-ECHO-FAMILY-1, same class as FIX-DSN-ECHO-2).
const dsnEchoCanary = "p4ss-CANARY-7"

func TestPostgresExecutor_ConnParseErrorNeverEchoesTheDSN(t *testing.T) {
	bad := map[string]string{
		"bad port":       "postgres://u:" + dsnEchoCanary + "@db.example:notaport/app",
		"bad URL escape": "postgres://u:" + dsnEchoCanary + "@db.example/app%zz",
		"unknown scheme": "mongodb://u:" + dsnEchoCanary + "@db.example/app",
		"stray quote":    "host='db.example password=" + dsnEchoCanary,
		"no at sign":     "postgres://u:" + dsnEchoCanary,
	}
	for name, dsn := range bad {
		t.Run(name, func(t *testing.T) {
			e := &PostgresExecutor{name: "pg", dsn: dsn, allowedRefs: []string{"svc-"}}
			c, err := e.conn(context.Background())
			require.Error(t, err)
			require.Nil(t, c)
			require.Contains(t, err.Error(), "postgresql: connect")
			require.NotContains(t, err.Error(), dsnEchoCanary)
			require.NotContains(t, err.Error(), "db.example")
		})
	}
}
