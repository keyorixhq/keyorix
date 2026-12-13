package storage

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestNativeReadPool_CountsAndLogsTooManyClients (pg-gated): the native pgxpool
// opens its connections outside capacityConnector, so a 53300 refusal there used
// to be neither counted nor logged. A role with CONNECTION LIMIT 1 holds one
// connection; the pool's own dial is the refused second one.
func TestNativeReadPool_CountsAndLogsTooManyClients(t *testing.T) {
	base := pgTestDSN(t)
	dsn := pgIsolatedDatabaseDSN(t, base)
	cc, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	admin := pgRawOpen(t, base)

	role := fmt.Sprintf("cap_native_%d_%d", os.Getpid(), capacityRoleCounter.Add(1))
	password := fmt.Sprintf("pw%d%d", time.Now().UnixNano(), os.Getpid())
	roleIdent := pgx.Identifier{role}.Sanitize()
	require.NoError(t, admin.Exec(fmt.Sprintf(
		"CREATE ROLE %s LOGIN NOSUPERUSER CONNECTION LIMIT 1 PASSWORD '%s'", roleIdent, password)).Error)
	t.Cleanup(func() {
		cleaner := pgRawOpen(t, base)
		_ = cleaner.Exec("DROP ROLE IF EXISTS " + roleIdent).Error
	})

	d := &config.DatabaseConfig{DSN: fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable",
		cc.Host, cc.Port, role, password, cc.Database)}
	held, err := pgx.ConnectConfig(t.Context(), mustResolve(t, d))
	require.NoError(t, err, "the first connection fits CONNECTION LIMIT 1")
	t.Cleanup(func() { _ = held.Close(t.Context()) })

	pool, err := openPostgresNativeReadPool(d, 2)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	var logged []string
	prev := tooManyClientsLog
	tooManyClientsLog = &rateLimitedLog{now: time.Now, out: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	t.Cleanup(func() { tooManyClientsLog = prev })

	before := testutil.ToFloat64(tooManyClientsTotal)
	_, err = pool.Acquire(t.Context())
	require.Error(t, err, "the pool's dial exceeds the role's CONNECTION LIMIT 1")
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	require.True(t, ok, "the refusal reaches the caller as the driver error: %v", err)
	assert.Equal(t, "53300", pgErr.Code)
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal), "a refused native-pool dial is counted once")
	require.Len(t, logged, 1, "and logged with the shared message")
	assert.True(t, strings.HasPrefix(logged[0], "ERROR: PostgreSQL refused a connection with SQLSTATE 53300"), logged[0])
}

func mustResolve(t *testing.T, d *config.DatabaseConfig) *pgx.ConnConfig {
	t.Helper()
	cc, err := config.ResolvePostgresConnConfig(d)
	require.NoError(t, err)
	return cc
}
