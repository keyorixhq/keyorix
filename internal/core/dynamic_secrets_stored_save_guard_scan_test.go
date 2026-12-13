package core

import (
	"bytes"
	"context"
	"log"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// DSN-SAVE-TAILS-2 item 4: the startup scan lists the stored admin_dsn values that
// the save guard now refuses: no TLS for redis/mongodb (the SECURITY lines) and no
// host for postgres/mysql (a WARNING). Config ids only; never fatal.
func TestDynamicSecrets_StartupScan_ListsStoredPlaintextAndHostless(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	c, db := newSQLTransportCore(t, false)
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}))
	clean := storeTransportTestConfig(t, c, "clean", "redis", noSQLGood["redis"])
	redisPlain := storeTransportTestConfig(t, c, "redis-plain", "redis", noSQLPlaintextRefusals[0].dsn)
	mongoPlain := storeTransportTestConfig(t, c, "mongo-plain", "mongodb", noSQLPlaintextRefusals[1].dsn)
	myHostless := storeTransportTestConfig(t, c, "my-hostless", "mysql", "u:s3cret@tcp()/db")
	pgHostless := storeTransportTestConfig(t, c, "pg-hostless", "postgres", "postgres:///db")
	pgNamed := storeTransportTestConfig(t, c, "pg-named", "postgres", "postgres://u:s3cret@db.example.com/db?sslmode=verify-full")

	ids := func(re string) []string {
		var got []string
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(buf.String(), -1) {
			got = append(got, m[1])
		}
		return got
	}
	id := func(cfgs ...*models.DynamicSecretConfig) []string {
		var out []string
		for _, cfg := range cfgs {
			out = append(out, strconv.FormatUint(uint64(cfg.ID), 10))
		}
		return out
	}

	n, err := c.LogStoredAdminDSNRefusals(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.ElementsMatch(t, id(redisPlain, mongoPlain), ids(`SECURITY: dynamic secrets: config (\d+) stores`), buf.String())

	buf.Reset()
	n, err = c.LogStoredHostlessAdminDSNs(context.Background(), 20)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.ElementsMatch(t, id(myHostless, pgHostless), ids(`WARNING: dynamic secrets: config (\d+) stores a \w+ admin_dsn that names no host`), buf.String())
	assert.NotContains(t, ids(`config (\d+)`), id(clean, pgNamed)[0])
	for _, leak := range []string{"s3cret", "db.example.com", "my-hostless", "pg-hostless"} {
		assert.NotContains(t, buf.String(), leak, "the lines carry the config id only")
	}

	// The cap: one line each up to the limit, then the count of the rest.
	buf.Reset()
	n, err = c.LogStoredHostlessAdminDSNs(context.Background(), 1)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Len(t, ids(`WARNING: dynamic secrets: config (\d+) stores`), 1)
	assert.Contains(t, buf.String(), "... and 1 more config(s)")
}
