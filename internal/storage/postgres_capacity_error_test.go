package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
)

const (
	capacityTestHost     = "db-primary.internal.example"
	capacityTestPassword = "hunter2-capacity-canary"
)

// tooManyClientsDriverError is what pgx returns when the server answers the
// startup packet with FATAL 53300: a connect error that names the host, user and
// database in its text and wraps the server's PgError.
func tooManyClientsDriverError() error {
	pgErr := &pgconn.PgError{Severity: "FATAL", Code: "53300", Message: "sorry, too many clients already"}
	return fmt.Errorf("failed to connect to `host=%s user=keyorix database=keyorix password=%s`: server error: %w",
		capacityTestHost, capacityTestPassword, pgErr)
}

func TestClassifyPostgresCapacityError(t *testing.T) {
	before := testutil.ToFloat64(tooManyClientsTotal)

	driverErr := tooManyClientsDriverError()
	got := classifyPostgresCapacityError(driverErr)

	require.Error(t, got)
	assert.ErrorIs(t, got, ErrPostgresTooManyClients)
	assert.ErrorIs(t, got, corestorage.ErrStorageReadUnavailable, "answered as a storage outage by every transport")
	assert.True(t, IsPostgresTooManyClients(got))
	typed, ok := errors.AsType[*PostgresTooManyClientsError](got)
	require.True(t, ok, "a *PostgresTooManyClientsError")
	assert.Same(t, typed, got)
	pgErr, ok := errors.AsType[*pgconn.PgError](got)
	require.True(t, ok, "the driver error stays reachable through errors.As")
	assert.Equal(t, "53300", pgErr.Code)
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal), "one refusal, one count")

	// the case matrix's error-path row: the text repeats neither the DSN, nor the host,
	// nor the password, nor the driver's connect text
	for _, leak := range []string{capacityTestHost, capacityTestPassword, "keyorix", "host=", "password="} {
		assert.NotContains(t, got.Error(), leak)
		assert.NotContains(t, fmt.Sprintf("%v %+v %s", got, got, got), leak)
	}
	assert.Contains(t, got.Error(), "53300")

	// classifying again neither re-wraps nor counts again
	again := classifyPostgresCapacityError(got)
	assert.Same(t, got, again)
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal))
}

func TestClassifyPostgresCapacityError_LeavesOtherErrorsAlone(t *testing.T) {
	before := testutil.ToFloat64(tooManyClientsTotal)
	for name, err := range map[string]error{
		"nil":                    nil,
		"invalid_password":       &pgconn.PgError{Code: "28P01", Message: "password authentication failed"},
		"cannot_connect_now":     &pgconn.PgError{Code: "57P03", Message: "the database system is starting up"},
		"connection refused":     errors.New("dial tcp: connection refused"),
		"text that says 53300":   errors.New("something mentioned 53300 in prose"),
		"wrapped other SQLSTATE": fmt.Errorf("x: %w", &pgconn.PgError{Code: "53200", Message: "out of memory"}),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, err, classifyPostgresCapacityError(err), "returned unchanged")
			assert.False(t, IsPostgresTooManyClients(err))
		})
	}
	assert.Equal(t, before, testutil.ToFloat64(tooManyClientsTotal), "nothing counted")
}

type fakeConnector struct {
	err   error
	calls atomic.Int32
}

func (f *fakeConnector) Connect(context.Context) (driver.Conn, error) {
	f.calls.Add(1)
	return nil, f.err
}

func (f *fakeConnector) Driver() driver.Driver { return nil }

// TestCapacityConnector_ThroughDatabaseSQL drives the real database/sql path: the
// pool's own error return carries the typed error, for every caller of the pool.
func TestCapacityConnector_ThroughDatabaseSQL(t *testing.T) {
	before := testutil.ToFloat64(tooManyClientsTotal)
	fc := &fakeConnector{err: tooManyClientsDriverError()}
	db := sql.OpenDB(capacityConnector{fc})
	t.Cleanup(func() { _ = db.Close() })

	err := db.PingContext(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPostgresTooManyClients)
	assert.NotContains(t, err.Error(), capacityTestHost)
	assert.NotContains(t, err.Error(), capacityTestPassword)
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal))

	// a different failure passes through untouched
	other := errors.New("dial tcp: connection refused")
	fc2 := &fakeConnector{err: other}
	db2 := sql.OpenDB(capacityConnector{fc2})
	t.Cleanup(func() { _ = db2.Close() })
	err = db2.PingContext(context.Background())
	assert.ErrorIs(t, err, other)
	assert.False(t, IsPostgresTooManyClients(err))
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal))
}

func TestTooManyClientsLog_AtMostOncePerMinute(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	var lines []string
	l := &rateLimitedLog{
		now: func() time.Time { return now },
		out: func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
	}

	for range 50 {
		l.maybeLog()
	}
	assert.Len(t, lines, 1, "50 occurrences in the same instant log once")

	now = now.Add(59 * time.Second)
	l.maybeLog()
	assert.Len(t, lines, 1, "still inside the minute")

	now = now.Add(2 * time.Second)
	l.maybeLog()
	assert.Len(t, lines, 2, "a minute after the first line it logs again")
	l.maybeLog()
	assert.Len(t, lines, 2)
}

func TestTooManyClientsMessage_NamesTheNumbersAndBothFixes(t *testing.T) {
	msg := tooManyClientsMessage(&poolBudget{perReplica: 45, replicas: 3, usable: 97})
	for _, want := range []string{
		"SQLSTATE 53300",
		"up to 45 connections",
		"3 replica(s)",
		"135 in total",
		"97 usable server slots",
		"lower storage.database.max_open_conns",
		"raise max_connections",
		"keyorix_db_pool_too_many_clients_total",
		"once a minute",
	} {
		assert.Contains(t, msg, want)
	}

	// before the startup lookup ran (or when it failed) the line still gives both fixes
	generic := tooManyClientsMessage(nil)
	assert.Contains(t, generic, "SQLSTATE 53300")
	assert.Contains(t, generic, "lower storage.database.max_open_conns")
	assert.Contains(t, generic, "raise max_connections")
	for _, m := range []string{msg, generic} {
		assert.NotContains(t, m, capacityTestHost)
		assert.False(t, strings.Contains(m, "password"), "no credential wording: %q", m)
	}
}

var capacityRoleCounter atomic.Int64

// TestCapacityConnector_RealServerRefusal (pg-gated) makes a real Postgres answer
// 53300: a dedicated login role with CONNECTION LIMIT 1 refuses its second
// connection. The refusal comes from the role's own limit, so it does not depend
// on the server's max_connections or on how many slots other tests hold. The role
// is created NOSUPERUSER on purpose: PostgreSQL exempts superusers from
// CONNECTION LIMIT, and the CI server's DSN user is one.
func TestCapacityConnector_RealServerRefusal(t *testing.T) {
	base := pgTestDSN(t)
	dsn := pgIsolatedDatabaseDSN(t, base)
	cc, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	admin := pgRawOpen(t, base)

	role := fmt.Sprintf("cap_limit_%d_%d", os.Getpid(), capacityRoleCounter.Add(1))
	password := fmt.Sprintf("pw%d%d", time.Now().UnixNano(), os.Getpid())
	roleIdent := pgx.Identifier{role}.Sanitize()
	require.NoError(t, admin.Exec(fmt.Sprintf(
		"CREATE ROLE %s LOGIN NOSUPERUSER CONNECTION LIMIT 1 PASSWORD '%s'", roleIdent, password)).Error)
	// registered before the pool's cleanups, so it runs after they closed every connection
	t.Cleanup(func() {
		cleaner := pgRawOpen(t, base)
		_ = cleaner.Exec("DROP ROLE IF EXISTS " + roleIdent).Error
	})
	var isSuper bool
	require.NoError(t, admin.Raw("SELECT rolsuper FROM pg_roles WHERE rolname = ?", role).Scan(&isSuper).Error)
	require.False(t, isSuper, "a superuser is exempt from CONNECTION LIMIT, the test would prove nothing")

	cc.User = role
	cc.Password = password
	db := openClassifiedSQLDB(*cc)
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	before := testutil.ToFloat64(tooManyClientsTotal)
	var held []*sql.Conn
	t.Cleanup(func() {
		for _, c := range held {
			_ = c.Close()
		}
	})
	first, err := db.Conn(ctx)
	require.NoError(t, err, "the first connection fits CONNECTION LIMIT 1")
	held = append(held, first)
	// the first connection is held open (not returned to the pool), so the pool must
	// dial a second one, which the server has to refuse
	_, err = db.Conn(ctx)
	require.Error(t, err, "the second connection exceeds the role's CONNECTION LIMIT 1")
	assert.ErrorIs(t, err, ErrPostgresTooManyClients)
	assert.ErrorIs(t, err, corestorage.ErrStorageReadUnavailable)
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	require.True(t, ok)
	assert.Equal(t, "53300", pgErr.Code)
	assert.GreaterOrEqual(t, testutil.ToFloat64(tooManyClientsTotal), before+1)
	assert.NotContains(t, err.Error(), cc.Host)
	assert.NotContains(t, err.Error(), cc.Database)
}
