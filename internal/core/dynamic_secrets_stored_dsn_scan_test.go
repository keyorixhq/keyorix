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

	"github.com/keyorixhq/keyorix/internal/core/dsn"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// DSN-EGRESS-TAILS-1 (N1-T04 / C4-T05): at startup, one SECURITY line per stored
// config whose admin_dsn carries an option create and issue refuse (fixed text and
// the config id, never the DSN). Configs are stored past create's checks with
// storeTransportTestConfig (dynamic_secrets_nosql_transport_test.go).

// LogStoredAdminDSNRefusals logs one SECURITY line per stored config issue would
// refuse for an option, naming the config id only.
func TestDynamicSecrets_LogStoredAdminDSNRefusals(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	c, db := newSQLTransportCore(t, false)
	// The startup scan lists every project through ListProjectsWithCounts, which
	// reads secret_nodes, which newDynamicTestCore does not migrate.
	require.NoError(t, db.AutoMigrate(&models.SecretNode{}))
	clean := storeTransportTestConfig(t, c, "clean", "redis", noSQLGood["redis"])
	redisWeak := storeTransportTestConfig(t, c, "redis-weak", "redis", noSQLTransportRefusals[0].dsn)
	mongoWeak := storeTransportTestConfig(t, c, "mongo-weak", "mongodb", noSQLTransportRefusals[1].dsn)
	localFile := storeTransportTestConfig(t, c, "pg-file", "postgres", "postgres://admin:s3cret@127.0.0.1:5432/app?sslmode=verify-full&sslrootcert=/etc/keyorix/ca.pem")
	sqlGrace := storeTransportTestConfig(t, c, "pg-grace", "postgres", "postgres://admin:s3cret@127.0.0.1:5432/app?sslmode=require")

	n, err := c.LogStoredAdminDSNRefusals(context.Background())
	require.NoError(t, err)
	out := buf.String()
	want := []uint{redisWeak.ID, mongoWeak.ID, localFile.ID}
	if !dsn.StoredSQLTransportGrace {
		want = append(want, sqlGrace.ID)
	}
	assert.Equal(t, len(want), n)
	line := regexp.MustCompile(`SECURITY: dynamic secrets: config (\d+) stores an admin_dsn`)
	var got []string
	for _, m := range line.FindAllStringSubmatch(out, -1) {
		got = append(got, m[1])
	}
	var wantIDs []string
	for _, id := range want {
		wantIDs = append(wantIDs, uintString(id))
	}
	assert.ElementsMatch(t, wantIDs, got, out)
	assert.NotContains(t, got, uintString(clean.ID))
	for _, leak := range []string{"s3cret", "127.0.0.1", "skip_verify", "tlsInsecure", "sslrootcert", "/etc/keyorix", "redis-weak", "mongo-weak"} {
		assert.NotContains(t, out, leak, "the line carries the config id only")
	}

	// With the operator's flag only the local-file option is still refused.
	buf.Reset()
	c.SetDynamicAllowInsecureTransport(true)
	n, err = c.LogStoredAdminDSNRefusals(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n, buf.String())
}

func uintString(v uint) string { return strconv.FormatUint(uint64(v), 10) }
