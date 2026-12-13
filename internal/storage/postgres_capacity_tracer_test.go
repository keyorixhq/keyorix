package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// probeTracer stands in for the sole-writer tracker (internal/solewriter's
// Tracker, installed by config.SetSoleWriterQueryTracer). It also implements
// pgx.ConnectTracer, so the tests see whether connect hooks are handed on too.
type probeTracer struct {
	queryStarts, queryEnds []string
	connectStarts          int
	connectEnds            []error
}

type probeKey struct{}

func (p *probeTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	p.queryStarts = append(p.queryStarts, d.SQL)
	return context.WithValue(ctx, probeKey{}, d.SQL)
}

func (p *probeTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(probeKey{}).(string)
	p.queryEnds = append(p.queryEnds, sql)
}

func (p *probeTracer) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	p.connectStarts++
	return ctx
}

func (p *probeTracer) TraceConnectEnd(_ context.Context, d pgx.TraceConnectEndData) {
	p.connectEnds = append(p.connectEnds, d.Err)
}

func installProbeTracer(t *testing.T) *probeTracer {
	t.Helper()
	probe := &probeTracer{}
	config.SetSoleWriterQueryTracer(probe)
	t.Cleanup(config.ClearSoleWriterSessionTagForTest)
	return probe
}

// TestNativeReadPool_KeepsSoleWriterTracer: a single-writer server installs its
// sole-writer tracker on every connection it opens (config.ResolvePostgresConnConfig).
// The native read pool adds its 53300 tracer on top and must chain the tracker,
// not replace it: every query and connect hook still reaches the tracker, with
// the context it returns. No server needed: the hooks are called directly.
func TestNativeReadPool_KeepsSoleWriterTracer(t *testing.T) {
	probe := installProbeTracer(t)
	d := &config.DatabaseConfig{DSN: "host=db.invalid port=5439 user=kx dbname=keyorix sslmode=disable"}

	pool, err := openPostgresNativeReadPool(d, 2)
	require.NoError(t, err)
	defer pool.Close()
	tr := pool.Config().ConnConfig.Tracer
	require.NotNil(t, tr)

	ctx := tr.TraceQueryStart(t.Context(), nil, pgx.TraceQueryStartData{SQL: "UPDATE roles SET name = $1"})
	tr.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})
	assert.Equal(t, []string{"UPDATE roles SET name = $1"}, probe.queryStarts, "the tracker sees the statement")
	assert.Equal(t, []string{"UPDATE roles SET name = $1"}, probe.queryEnds, "and its end, with the context it returned")

	ct, ok := tr.(pgx.ConnectTracer)
	require.True(t, ok, "the 53300 connect hook is still installed")
	refused := &pgconn.PgError{Code: sqlstateTooManyConnections}
	prev := tooManyClientsLog
	tooManyClientsLog = &rateLimitedLog{now: time.Now, out: func(string, ...any) {}}
	t.Cleanup(func() { tooManyClientsLog = prev })
	before := testutil.ToFloat64(tooManyClientsTotal)
	ct.TraceConnectEnd(ct.TraceConnectStart(t.Context(), pgx.TraceConnectStartData{}), pgx.TraceConnectEndData{Err: refused})
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal), "the 53300 is counted once")
	assert.Equal(t, 1, probe.connectStarts, "a ConnectTracer behind it gets the connect start")
	assert.Equal(t, []error{refused}, probe.connectEnds, "and the unchanged connect error")
}

// TestNativeReadPool_TracerWithoutSoleWriter: without a sole-writer tracker the
// chained tracer has nothing to hand on to and its query hooks stay no-ops.
func TestNativeReadPool_TracerWithoutSoleWriter(t *testing.T) {
	config.ClearSoleWriterSessionTagForTest()
	d := &config.DatabaseConfig{DSN: "host=db.invalid port=5439 user=kx dbname=keyorix sslmode=disable"}
	pool, err := openPostgresNativeReadPool(d, 2)
	require.NoError(t, err)
	defer pool.Close()
	tr := pool.Config().ConnConfig.Tracer
	ctx := t.Context()
	require.Equal(t, ctx, tr.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: "SELECT 1"}))
	tr.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})
	ct, ok := tr.(pgx.ConnectTracer)
	require.True(t, ok)
	require.Equal(t, ctx, ct.TraceConnectStart(ctx, pgx.TraceConnectStartData{}))
	ct.TraceConnectEnd(ctx, pgx.TraceConnectEndData{})
}

// TestNativeReadPool_CountsTooManyClientsBehindSoleWriterTracer (pg-gated):
// TestNativeReadPool_CountsAndLogsTooManyClients with a sole-writer tracker
// installed. The real refused dial is still counted once and reaches the caller
// as the driver error, and the tracker sees the same error on connect end.
func TestNativeReadPool_CountsTooManyClientsBehindSoleWriterTracer(t *testing.T) {
	base := pgTestDSN(t)
	dsn := pgIsolatedDatabaseDSN(t, base)
	cc, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	admin := pgRawOpen(t, base)

	role := fmt.Sprintf("cap_native_sw_%d_%d", os.Getpid(), capacityRoleCounter.Add(1))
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

	probe := installProbeTracer(t)
	pool, err := openPostgresNativeReadPool(d, 2)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	var logged int
	prev := tooManyClientsLog
	tooManyClientsLog = &rateLimitedLog{now: time.Now, out: func(string, ...any) { logged++ }}
	t.Cleanup(func() { tooManyClientsLog = prev })

	before := testutil.ToFloat64(tooManyClientsTotal)
	_, err = pool.Acquire(t.Context())
	require.Error(t, err, "the pool's dial exceeds the role's CONNECTION LIMIT 1")
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	require.True(t, ok, "the refusal reaches the caller as the driver error: %v", err)
	assert.Equal(t, "53300", pgErr.Code)
	assert.Equal(t, before+1, testutil.ToFloat64(tooManyClientsTotal), "counted once, not once per tracer")
	assert.Equal(t, 1, logged)
	require.NotEmpty(t, probe.connectEnds, "the tracker behind the 53300 tracer sees the dial")
	last, ok := errors.AsType[*pgconn.PgError](probe.connectEnds[len(probe.connectEnds)-1])
	require.True(t, ok)
	assert.Equal(t, "53300", last.Code)
}
