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

// DSN-SAVE-TAILS-1 item 2: the startup scan of stored admin_dsn values lists a stored
// redis or mongodb config that names no host, the same way it lists postgres and
// mysql ones (the save guard refuses them now). Config ids only.
func TestDynamicSecrets_StartupScan_ListsStoredHostlessNoSQL(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	c, db := newSQLTransportCore(t, false)
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}))
	redisHostless := storeTransportTestConfig(t, c, "redis-hostless", "redis", "rediss://u:s3cret@/0")
	mongoHostless := storeTransportTestConfig(t, c, "mongo-hostless", "mongodb", "mongodb://u:s3cret@/db?tls=true")
	redisNamed := storeTransportTestConfig(t, c, "redis-named", "redis", noSQLGood["redis"])
	mongoNamed := storeTransportTestConfig(t, c, "mongo-named", "mongodb", noSQLGood["mongodb"])

	n, err := c.LogStoredHostlessAdminDSNs(context.Background(), 20)
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	var got []string
	for _, m := range regexp.MustCompile(`WARNING: dynamic secrets: config (\d+) stores a (redis|mongodb) admin_dsn that names no host`).FindAllStringSubmatch(buf.String(), -1) {
		got = append(got, m[1])
	}
	want := []string{
		strconv.FormatUint(uint64(redisHostless.ID), 10),
		strconv.FormatUint(uint64(mongoHostless.ID), 10),
	}
	assert.ElementsMatch(t, want, got, buf.String())
	for _, named := range []*models.DynamicSecretConfig{redisNamed, mongoNamed} {
		assert.NotContains(t, got, strconv.FormatUint(uint64(named.ID), 10), "a config that names a host is not listed")
	}
	assert.NotContains(t, buf.String(), "s3cret", "the lines carry the config id only")
}
