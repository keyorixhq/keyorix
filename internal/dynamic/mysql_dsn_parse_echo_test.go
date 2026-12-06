package dynamic

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// malformedMySQLDSNs holds shapes mysql.ParseDSN rejects. The driver echoes the
// dbname and parameter values (never the user:password field itself), so the
// canary sits where a mistyped DSN would put it there.
var malformedMySQLDSNs = map[string]string{
	"bad dbname escape": "u:pw/" + dsnEchoCanary + "%zz",
	"bad bool value":    "u:pw@tcp(db.example:3306)/app?parseTime=" + dsnEchoCanary,
	"unknown tls name":  "u:pw@tcp(db.example:3306)/app?tls=" + dsnEchoCanary,
	"bad int value":     "u:pw@tcp(db.example:3306)/app?maxAllowedPacket=" + dsnEchoCanary,
	"unterminated addr": "u:" + dsnEchoCanary + "@tcp(db.example:3306/app",
}

func TestOpenMySQL_ParseErrorNeverEchoesTheDSN(t *testing.T) {
	for name, bad := range malformedMySQLDSNs {
		t.Run(name, func(t *testing.T) {
			_, err := openMySQL(context.Background(), bad, false, sqlTransportPolicy{})
			requireNoEcho(t, err, name)
		})
	}
}

func TestParseMySQLRevokeDSN_ErrorNeverEchoesTheDSN(t *testing.T) {
	for name, bad := range malformedMySQLDSNs {
		t.Run(name, func(t *testing.T) {
			_, _, err := parseMySQLRevokeDSN(bad)
			requireNoEcho(t, err, name)
		})
	}
}

// MySQLEngine.AdminDSNTransportWeakness (sql_transport.go) drops the parse
// error and answers nil, so no byte of the string leaves through it. Pin (green
// on main).
func TestMySQLAdminDSNTransportWeakness_MalformedDSNReturnsNoErrorText(t *testing.T) {
	for name, bad := range malformedMySQLDSNs {
		require.Nil(t, (&MySQLEngine{}).AdminDSNTransportWeakness(bad), name)
	}
}
