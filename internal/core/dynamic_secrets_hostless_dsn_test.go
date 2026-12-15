package core

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// DSN-SAVE-TAILS-2 item 2: a postgres or mysql admin_dsn that names no host passed
// the save guard (the drivers fill in the local host, which the dialer refuses), so
// a config that could never issue was stored. It is refused at save now; every form
// that names a host, a unix socket included, stays accepted.

var hostlessRefusals = []struct{ name, backend, dsn string }{
	{"mysql empty tcp()", "mysql", "u:s3cret@tcp()/db"},
	{"mysql port only", "mysql", "u:s3cret@tcp(:3306)/db"},
	{"mysql no address", "mysql", "u:s3cret@/db"},
	{"mysql empty unix()", "mysql", "u:s3cret@unix()/db"},
	{"postgres url no authority", "postgres", "postgres:///db"},
	{"postgres url empty host", "postgres", "postgres://u:s3cret@/db"},
	{"postgres url port only", "postgres", "postgres://u:s3cret@:5432/db"},
	{"postgres url empty list", "postgres", "postgres://u:s3cret@,/db"},
	{"postgres kv no host", "postgres", "dbname=db user=u password=s3cret"},
	{"postgres kv empty quoted host", "postgres", "host='' dbname=db user=u password=s3cret"},
	// DSN-SAVE-TAILS-1: redis and mongodb take their host from the URL authority too.
	{"redis no authority", "redis", "redis://"},
	{"redis tls no authority", "redis", "rediss:///0"},
	{"redis empty host", "redis", "redis://u:s3cret@/0"},
	{"redis port only", "redis", "redis://u:s3cret@:6379/0"},
	{"mongodb no authority", "mongodb", "mongodb://"},
	{"mongodb empty host", "mongodb", "mongodb://u:s3cret@/db?tls=true"},
	{"mongodb srv no host", "mongodb", "mongodb+srv://u:s3cret@/db"},
}

var hostAccepted = []struct{ name, backend, dsn string }{
	{"mysql tcp", "mysql", "u:s3cret@tcp(db.example.com:3306)/db?tls=true"},
	{"mysql tcp ipv4", "mysql", "u:s3cret@tcp(127.0.0.1:3306)/db?tls=true"},
	{"mysql tcp ipv6", "mysql", "u:s3cret@tcp([::1]:3306)/db?tls=true"},
	{"mysql unix socket", "mysql", "u:s3cret@unix(/var/run/mysqld/mysqld.sock)/db"},
	{"postgres url", "postgres", "postgres://u:s3cret@db.example.com/db?sslmode=verify-full"},
	{"postgres url port", "postgres", "postgresql://u:s3cret@db.example.com:5433/db?sslmode=verify-full"},
	{"postgres url ipv6", "postgres", "postgres://u:s3cret@[::1]:5432/db?sslmode=verify-full"},
	{"postgres url multi host", "postgres", "postgres://u:s3cret@db1.example.com:5432,db2.example.com:5432/db?sslmode=verify-full"},
	{"postgres url unix socket", "postgres", "postgres://u:s3cret@%2Fvar%2Frun%2Fpostgresql/db"},
	{"postgres url host query", "postgres", "postgres:///db?host=/var/run/postgresql"},
	{"postgres kv host", "postgres", "host=db.example.com dbname=db user=u password=s3cret sslmode=verify-full"},
	{"postgres kv unix socket", "postgres", "host=/var/run/postgresql dbname=db user=u password=s3cret"},
	{"redis tls", "redis", "rediss://u:s3cret@redis.example.com:6380/0"},
	{"redis tls loopback", "redis", "rediss://u:s3cret@127.0.0.1:6380/0"},
	{"mongodb tls", "mongodb", "mongodb://u:s3cret@mongo.example.com:27017/db?tls=true"},
	{"mongodb tls multi host", "mongodb", "mongodb://u:s3cret@a.example.com:27017,b.example.com:27017/db?tls=true"},
	{"mongodb srv", "mongodb", "mongodb+srv://u:s3cret@cluster.example.com/db"},
}

func TestDynamicSecrets_CreateConfig_RefusesHostlessDSN(t *testing.T) {
	t.Parallel()
	for _, tc := range hostlessRefusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := newSQLTransportCore(t, true) // the transport flag: only the host is in question
			_, err := createSQLConfig(c, "hostless", tc.backend, tc.dsn)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrValidation)
			assert.Contains(t, err.Error(), "names no host")
			assert.NotContains(t, err.Error(), "s3cret")
			var n int64
			require.NoError(t, db.Model(&models.DynamicSecretConfig{}).Count(&n).Error)
			assert.Zero(t, n, "nothing is stored")
		})
	}
}

func TestDynamicSecrets_UpdateAdminDSN_RefusesHostlessDSN(t *testing.T) {
	t.Parallel()
	// Without the operator's flag too: pgx reads a hostless postgres DSN as a unix
	// socket, and the transport check must not answer first (REVIEW-5476-DEEP-1).
	for _, allowInsecure := range []bool{true, false} {
		for _, tc := range hostlessRefusals {
			t.Run(fmt.Sprintf("%s/allow_insecure=%t", tc.name, allowInsecure), func(t *testing.T) {
				t.Parallel()
				c, _ := newSQLTransportCore(t, allowInsecure)
				good := hostAccepted[0].dsn
				switch tc.backend {
				case "postgres":
					good = hostAccepted[4].dsn
				case "redis", "mongodb":
					good = noSQLGood[tc.backend]
				}
				cfg, err := createSQLConfig(c, "edit", tc.backend, good)
				require.NoError(t, err)
				_, err = c.UpdateDynamicSecretConfigAdminDSN(context.Background(), &UpdateDynamicSecretConfigAdminDSNRequest{
					ConfigID: cfg.ID, AdminDSN: tc.dsn, ActorID: testAdminActorID,
				})
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrValidation)
				assert.Contains(t, err.Error(), "names no host")
				assert.Equal(t, good, storedTransportTestDSN(t, c, cfg), "the stored admin_dsn is unchanged")
			})
		}
	}
}

// The forms that name a host stay green, unix sockets included.
func TestDynamicSecrets_CreateConfig_HostNamedDSNAccepted(t *testing.T) {
	t.Parallel()
	for _, tc := range hostAccepted {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := newSQLTransportCore(t, true)
			_, err := createSQLConfig(c, "named", tc.backend, tc.dsn)
			assert.NoError(t, err)
		})
	}
}
