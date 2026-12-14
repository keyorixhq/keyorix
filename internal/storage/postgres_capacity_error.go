package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// sqlstateTooManyConnections is SQLSTATE 53300 (too_many_connections): the server
// has no free slot for the new backend, either because max_connections minus the
// superuser reserve is used up ("sorry, too many clients already") or because the
// role's CONNECTION LIMIT is.
const sqlstateTooManyConnections = "53300"

// ErrPostgresTooManyClients is what errors.Is matches for a connection attempt
// Postgres refused with SQLSTATE 53300. The condition is the server's capacity, not
// the request or the credentials, and it clears when connections are released or
// the server's limit is raised. The typed error also matches
// core.ErrStorageReadUnavailable (it unwraps to the shared sentinel), so every
// transport answers it as a storage outage: HTTP 503 + Retry-After with code
// storage_unavailable, gRPC Unavailable.
var ErrPostgresTooManyClients = errors.New("postgres refused the connection: too many clients (SQLSTATE 53300)")

// PostgresTooManyClientsError is the typed form of ErrPostgresTooManyClients. It
// wraps the driver error, so errors.As still reaches the *pgconn.PgError, but its
// own text is fixed: the driver's connect error names the host, port, user and
// database, and none of that belongs in an error that travels to logs and
// responses.
type PostgresTooManyClientsError struct{ cause error }

func (e *PostgresTooManyClientsError) Error() string { return ErrPostgresTooManyClients.Error() }

func (e *PostgresTooManyClientsError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrPostgresTooManyClients, storage.ErrStorageReadUnavailable}
	}
	return []error{ErrPostgresTooManyClients, storage.ErrStorageReadUnavailable, e.cause}
}

// NewPostgresTooManyClientsError is the typed error for cause, uncounted and
// unlogged, for tests of the layers above storage (the HTTP and gRPC mappers) that
// need the exact value a refused connection produces without a Postgres server.
func NewPostgresTooManyClientsError(cause error) error {
	return &PostgresTooManyClientsError{cause: cause}
}

// IsPostgresTooManyClients reports whether err is, or wraps, a Postgres refusal
// with SQLSTATE 53300.
func IsPostgresTooManyClients(err error) bool {
	if errors.Is(err, ErrPostgresTooManyClients) {
		return true
	}
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == sqlstateTooManyConnections
}

// classifyPostgresCapacityError is the storage layer's classification of a
// Postgres connection error: a SQLSTATE 53300 becomes a *PostgresTooManyClientsError
// (counted and logged at most once a minute); anything else is returned as is.
func classifyPostgresCapacityError(err error) error {
	if err == nil || !IsPostgresTooManyClients(err) || errors.Is(err, ErrPostgresTooManyClients) {
		return err // not 53300, or already classified (and counted)
	}
	tooManyClientsTotal.Inc()
	tooManyClientsLog.maybeLog()
	return &PostgresTooManyClientsError{cause: err}
}

// capacityConnector wraps a driver.Connector so every connection a pool opens
// (request pool, lock pools, the migration and audit-index helpers) passes through
// classifyPostgresCapacityError. 53300 is raised while the backend starts, so
// Connect is the one place all pools share; database/sql and GORM hand its error
// back to the caller unchanged.
type capacityConnector struct{ driver.Connector }

func (c capacityConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, classifyPostgresCapacityError(err)
	}
	return conn, nil
}

// capacityConnectTracer is the pgxpool counterpart of capacityConnector: pgxpool
// dials through pgx.ConnectConfig, not a driver.Connector, so the connect-end
// hook of the config's Tracer is where the native read pool sees the server's
// 53300. It counts and logs exactly as the database/sql path does; the error
// still reaches the caller unchanged.
//
// next is the Tracer the resolved config already carries (a single-writer
// server's sole-writer tracker, config.ResolvePostgresConnConfig) and every hook
// hands on to it, so installing this tracer never takes a statement away from
// the tracker. nil when the config had none.
type capacityConnectTracer struct{ next pgx.QueryTracer }

// ConnConfig.Tracer is typed pgx.QueryTracer and pgx finds the ConnectTracer by
// type assertion, so the query hooks exist to satisfy the type and only delegate.
func (t capacityConnectTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if t.next != nil {
		return t.next.TraceQueryStart(ctx, conn, data)
	}
	return ctx
}

func (t capacityConnectTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if t.next != nil {
		t.next.TraceQueryEnd(ctx, conn, data)
	}
}

func (t capacityConnectTracer) TraceConnectStart(ctx context.Context, data pgx.TraceConnectStartData) context.Context {
	if next, ok := t.next.(pgx.ConnectTracer); ok {
		return next.TraceConnectStart(ctx, data)
	}
	return ctx
}

func (t capacityConnectTracer) TraceConnectEnd(ctx context.Context, data pgx.TraceConnectEndData) {
	_ = classifyPostgresCapacityError(data.Err)
	if next, ok := t.next.(pgx.ConnectTracer); ok {
		next.TraceConnectEnd(ctx, data)
	}
}

// openClassifiedSQLDB is stdlib.OpenDB with the connector wrapped by
// capacityConnector.
func openClassifiedSQLDB(cc pgx.ConnConfig, opts ...stdlib.OptionOpenDB) *sql.DB {
	return sql.OpenDB(capacityConnector{stdlib.GetConnector(cc, opts...)})
}

var tooManyClientsTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "keyorix_db_pool_too_many_clients_total",
	Help: "Connection attempts PostgreSQL refused with SQLSTATE 53300 (too many clients): the replicas' pools together exceed max_connections minus superuser_reserved_connections. Any increase means requests that needed a new connection are failing; each is answered 503 storage_unavailable (gRPC Unavailable) on every path; see docs/SIZING.md, PostgreSQL connection budget for multiple replicas.",
})

// tooManyClientsLogInterval is the least time between two log lines for the same
// condition; every occurrence is still counted.
const tooManyClientsLogInterval = time.Minute

// poolBudget is what the 53300 log line quotes: this replica's connection total,
// the declared replica count and the server's usable slots (0 when the startup
// lookup failed). It is set once at start-up by warnPostgresPoolHeadroom.
type poolBudget struct{ perReplica, replicas, usable int }

var currentPoolBudget atomic.Pointer[poolBudget]

type rateLimitedLog struct {
	mu   sync.Mutex
	last time.Time
	now  func() time.Time
	out  func(format string, args ...any)
}

var tooManyClientsLog = &rateLimitedLog{now: time.Now, out: log.Printf}

// maybeLog writes the 53300 line unless one was written less than
// tooManyClientsLogInterval ago.
func (l *rateLimitedLog) maybeLog() {
	l.mu.Lock()
	now := l.now()
	if !l.last.IsZero() && now.Sub(l.last) < tooManyClientsLogInterval {
		l.mu.Unlock()
		return
	}
	l.last = now
	l.mu.Unlock()
	l.out("%s", tooManyClientsMessage(currentPoolBudget.Load()))
}

// tooManyClientsMessage is the log line: the same three numbers and the same two
// fixes as the startup warning (poolBudgetFixes), plus what the counter is.
func tooManyClientsMessage(b *poolBudget) string {
	msg := "ERROR: PostgreSQL refused a connection with SQLSTATE 53300 (too many clients): requests that need a new " +
		"connection fail until slots free up. "
	if b != nil {
		msg += budgetSummary(b.perReplica, b.replicas, b.usable) + " "
	} else {
		msg += "The pools of all replicas together exceed the server's usable connection slots. "
	}
	usable := 0
	if b != nil {
		usable = b.usable
	}
	return msg + poolBudgetFixes(usable) + " Occurrences are counted in keyorix_db_pool_too_many_clients_total; " +
		"this line is logged at most once a minute."
}
