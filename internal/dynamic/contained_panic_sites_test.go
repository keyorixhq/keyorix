package dynamic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// DBCLIENT-CLOSE-NOV-4 item 2: one contained-panic test per dynamic engine whose
// client library has no hostile frame that panics it in plaintext (postgres, mongodb,
// redis; MySQL has mysql_issue_panic_cleanup_test.go and the TLS tests). Each hands
// Issue (through the Issue-only seam variable, like openMySQLAdmin) a real client
// connected to a loopback server, with a hook that panics inside the library's call
// path after the connection is in use. The panic value is a string carrying the DSN's
// secret and host: Contain must withhold it. What the tests check, per site:
//   - the caller gets *EngineClientPanicError{backend, Issue}, not a panic;
//   - neither the error nor the log carries the DSN, the host or the panic value;
//   - the server sees the client close the connection.
//
// They are coverage tests of the wiring (seam, Contain, the deferred close), not a
// proof of a library bug: no frame is known to panic these clients.

const (
	sitePanicDSN   = "admin:hunter2@db.internal:5432/app"
	sitePanicValue = "boom while talking to admin:hunter2@db.internal"
)

// serveObserved runs a loopback server that calls reply for every chunk a client sends
// and reports, on the returned channel, the first connection the CLIENT closed (an EOF
// or reset; the server's own 5 s deadline does not count).
func serveObserved(t *testing.T, reply func(c net.Conn, first bool, chunk []byte)) (addr string, clientClosed <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	closed := make(chan struct{})
	var once sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				for first := true; ; first = false {
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
					n, err := c.Read(buf)
					if err != nil {
						var ne net.Error
						if !(errors.As(err, &ne) && ne.Timeout()) {
							once.Do(func() { close(closed) })
						}
						return
					}
					reply(c, first, buf[:n])
				}
			}()
		}
	}()
	return ln.Addr().String(), closed
}

// closeSpy reports when the server side of a connection is closed by handleFakeMongoConn,
// which does so as soon as its read fails (the client closed) or after 30 s.
type closeSpy struct {
	net.Conn
	once   *sync.Once
	closed chan struct{}
}

func (c closeSpy) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func serveFakeMongoObserved(t *testing.T) (uri string, clientClosed <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	closed := make(chan struct{})
	once := new(sync.Once)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeMongoConn(closeSpy{Conn: c, once: once, closed: closed})
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return fmt.Sprintf("mongodb://127.0.0.1:%s/admin?directConnection=true&serverSelectionTimeoutMS=5000", port), closed
}

func issueThroughContain(t *testing.T, backend string) (eng CredentialEngine, err error) {
	t.Helper()
	eng, err = New(backend, true, true)
	if err != nil {
		t.Fatalf("New(%s): %v", backend, err)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic reached the caller of the contained %s engine: %v", backend, r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, err = eng.Issue(ctx, sitePanicDSN, "", time.Minute)
	}()
	return eng, err
}

func assertSiteContained(t *testing.T, eng CredentialEngine, err error, logs *bytes.Buffer, clientClosed <-chan struct{}) {
	t.Helper()
	assertSiteContainedOp(t, eng, "Issue", err, logs, clientClosed)
}

func assertSiteContainedOp(t *testing.T, eng CredentialEngine, op string, err error, logs *bytes.Buffer, clientClosed <-chan struct{}) {
	t.Helper()
	var pe *EngineClientPanicError
	if !errors.As(err, &pe) || pe.Name != eng.BackendType() || pe.Op != op {
		t.Fatalf("want *EngineClientPanicError{%s, %s}, got %#v", eng.BackendType(), op, err)
	}
	for _, leak := range []string{"hunter2", "db.internal", "boom while", "127.0.0.1"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
		if strings.Contains(logs.String(), leak) {
			t.Errorf("log leaks %q:\n%s", leak, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "panicked in "+op) && !strings.Contains(logs.String(), "SECURITY") {
		t.Errorf("Contain must still log the contained panic:\n%s", logs.String())
	}
	select {
	case <-clientClosed:
	case <-time.After(releaseWait):
		t.Error("the server never saw the client close its connection after the contained panic")
	}
}

// releaseWait is well under the server's 5 s (redis, postgres) and 30 s (mongodb) idle deadlines.
const releaseWait = 1500 * time.Millisecond

// ---- redis ---------------------------------------------------------------------

type redisPanicHook struct{}

func (redisPanicHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (redisPanicHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		_ = next(ctx, cmd) // the command goes out on a live pooled connection first
		panic(sitePanicValue)
	}
}
func (redisPanicHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestRedisIssue_ContainedClientPanic(t *testing.T) {
	addr, closed := serveObserved(t, func(c net.Conn, _ bool, _ []byte) { _, _ = c.Write([]byte("+OK\r\n")) })
	orig := connectRedisAdmin
	t.Cleanup(func() { connectRedisAdmin = orig })
	connectRedisAdmin = func(context.Context, string, bool, bool, *ConnTracker) (*redis.Client, error) {
		c := redis.NewClient(&redis.Options{Addr: addr, Protocol: 2, DisableIdentity: true, MaxRetries: -1})
		c.AddHook(redisPanicHook{})
		return c, nil
	}
	logs := captureLog(t)
	eng, err := issueThroughContain(t, "redis")
	assertSiteContained(t, eng, err, logs, closed)
}

// ---- postgres ------------------------------------------------------------------

type pgPanicTracer struct{}

func (pgPanicTracer) TraceQueryStart(context.Context, *pgx.Conn, pgx.TraceQueryStartData) context.Context {
	panic(sitePanicValue)
}
func (pgPanicTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestPostgresIssue_ContainedClientPanic(t *testing.T) {
	authOKReady := append([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}, 'Z', 0, 0, 0, 5, 'I')
	addr, closed := serveObserved(t, func(c net.Conn, first bool, _ []byte) {
		if first { // the startup message; sslmode=disable, so there is no SSLRequest
			_, _ = c.Write(authOKReady)
		}
	})
	orig := dialPostgresAdmin
	t.Cleanup(func() { dialPostgresAdmin = orig })
	dialPostgresAdmin = func(ctx context.Context, _ string, _ bool, _ sqlTransportPolicy, _ *ConnTracker) (*pgx.Conn, error) {
		cfg, err := pgx.ParseConfig("postgres://u:p@" + addr + "/db?sslmode=disable")
		if err != nil {
			return nil, err
		}
		cfg.Tracer = pgPanicTracer{}
		return pgx.ConnectConfig(ctx, cfg)
	}
	logs := captureLog(t)
	eng, err := issueThroughContain(t, "postgres")
	assertSiteContained(t, eng, err, logs, closed)
}

// ---- mongodb -------------------------------------------------------------------

func TestMongoIssue_ContainedClientPanic(t *testing.T) {
	uri, closed := serveFakeMongoObserved(t)
	orig := connectMongoAdmin
	t.Cleanup(func() { connectMongoAdmin = orig })
	connectMongoAdmin = func(context.Context, string, bool, bool, *ConnTracker) (*mongo.Client, error) {
		return mongo.Connect(options.Client().ApplyURI(uri).SetMonitor(&event.CommandMonitor{
			Started: func(_ context.Context, e *event.CommandStartedEvent) {
				if e.CommandName == "createUser" { // runs on the caller's goroutine, after the handshake
					panic(sitePanicValue)
				}
			},
		}))
	}
	logs := captureLog(t)
	eng, err := issueThroughContain(t, "mongodb")
	assertSiteContained(t, eng, err, logs, closed)
}
