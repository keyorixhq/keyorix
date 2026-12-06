package rotation

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMySQLExecutor_ConnParseErrorNeverEchoesTheDSN(t *testing.T) {
	bad := map[string]string{
		"bad dbname escape": "u:pw/" + dsnEchoCanary + "%zz",
		"bad bool value":    "u:pw@tcp(db.example:3306)/app?parseTime=" + dsnEchoCanary,
		"unknown tls name":  "u:pw@tcp(db.example:3306)/app?tls=" + dsnEchoCanary,
		"unterminated addr": "u:" + dsnEchoCanary + "@tcp(db.example:3306/app",
	}
	for name, dsn := range bad {
		t.Run(name, func(t *testing.T) {
			e := &MySQLExecutor{name: "my", dsn: dsn, allowedRefs: []string{"svc-"}}
			c, err := e.conn(context.Background())
			require.Error(t, err)
			require.Nil(t, c)
			require.Contains(t, err.Error(), "mysql: open")
			require.NotContains(t, err.Error(), dsnEchoCanary)
			require.NotContains(t, err.Error(), "db.example")
		})
	}
}
