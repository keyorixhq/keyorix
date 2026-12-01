package rotation

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/keyorixhq/keyorix/internal/dynamic"
)

// DBCLIENT-SEAMS-NOV-1 item 1 (rotation side): the real conn() of the postgres, mongodb
// and redis executors (not the newConn seam, which replaces it) records what the client
// library dials, and closes it when a library panic unwinds. Each test runs Rotate as core
// gets the executor (through NewManager, so contained) against a loopback server, injects
// the panic through the executor's configure hook at the point named, and checks:
//   - the caller gets *dynamic.EngineClientPanicError{name, Rotate}, not a panic;
//   - neither the error nor the log carries the DSN, host or panic value;
//   - the server sees the client close the connection.
//
// dynamic's contained_panic_open_test.go has the controls (the same panic with no tracker
// leaves the connection open) for the shared ConnTracker.

const releaseWait = 1500 * time.Millisecond

// observed is a loopback server that reports the first connection the CLIENT closed (an
// EOF or reset; the server's own 5 s idle deadline does not count).
type observed struct {
	addr   string
	closed chan struct{}
}

func serveObserved(t *testing.T, handle func(c net.Conn)) *observed {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	o := &observed{addr: ln.Addr().String(), closed: make(chan struct{})}
	var once sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				handle(&closeNotifier{Conn: c, notify: func() { once.Do(func() { close(o.closed) }) }})
			}()
		}
	}()
	return o
}

// closeNotifier reports a read error that is not the server's own deadline as a client close.
type closeNotifier struct {
	net.Conn
	notify func()
}

func (c *closeNotifier) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Conn.Read(p)
	if err != nil {
		var ne net.Error
		if !(errors.As(err, &ne) && ne.Timeout()) {
			c.notify()
		}
	}
	return n, err
}

func (o *observed) hostPort() string {
	_, port, _ := net.SplitHostPort(o.addr)
	return "localhost:" + port // not the loopback IP, which the leak check below rejects
}

func rotateContained(t *testing.T, raw Executor, name string) (logs string, err error) {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	e, ok := NewManager([]Executor{raw}).Get(name)
	if !ok {
		t.Fatal("executor missing")
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic reached the caller of the contained executor: %v", r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err = e.Rotate(ctx, "app_svc", "new-value")
	}()
	return buf.String(), err
}

func assertRotateContained(t *testing.T, name string, err error, logs string, o *observed) {
	t.Helper()
	var pe *dynamic.EngineClientPanicError
	if !errors.As(err, &pe) || pe.Name != name || pe.Op != "Rotate" {
		t.Fatalf("want *dynamic.EngineClientPanicError{%s, Rotate}, got %#v", name, err)
	}
	for _, leak := range []string{"hunter2", "db.internal", "new-value", "127.0.0.1"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
		if strings.Contains(logs, leak) {
			t.Errorf("log leaks %q:\n%s", leak, logs)
		}
	}
	select {
	case <-o.closed:
	case <-time.After(releaseWait):
		t.Error("the server never saw the client close its connection after the contained panic")
	}
}

// ---- postgres ------------------------------------------------------------------

func pgStartupServer(t *testing.T) *observed {
	authOKReady := append([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}, 'Z', 0, 0, 0, 5, 'I')
	return serveObserved(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		for first := true; ; first = false {
			if _, err := c.Read(buf); err != nil {
				return
			}
			if first { // the startup message; sslmode=disable, so there is no SSLRequest
				_, _ = c.Write(authOKReady)
			}
		}
	})
}

type pgPanicTracer struct{}

func (pgPanicTracer) TraceQueryStart(context.Context, *pgx.Conn, pgx.TraceQueryStartData) context.Context {
	panic(panicValue)
}
func (pgPanicTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestPostgresExecutor_PanicWhileConnectingClosesDialedConn(t *testing.T) {
	o := pgStartupServer(t)
	raw := NewPostgresExecutor("pg", "postgres://admin:hunter2@"+o.hostPort()+"/db?sslmode=disable", []string{"app_"})
	// After the handshake, before the connection is handed back: only the tracker can
	// reach it (Rotate's deferred Close is not registered yet).
	raw.configure = func(cfg *pgx.ConnConfig) {
		cfg.AfterConnect = func(context.Context, *pgconn.PgConn) error { panic(panicValue) }
	}
	logs, err := rotateContained(t, raw, "pg")
	assertRotateContained(t, "pg", err, logs, o)
}

func TestPostgresExecutor_PanicInExecClosesDialedConn(t *testing.T) {
	o := pgStartupServer(t)
	raw := NewPostgresExecutor("pg", "postgres://admin:hunter2@"+o.hostPort()+"/db?sslmode=disable", []string{"app_"})
	raw.configure = func(cfg *pgx.ConnConfig) { cfg.Tracer = pgPanicTracer{} }
	logs, err := rotateContained(t, raw, "pg")
	assertRotateContained(t, "pg", err, logs, o)
}

// ---- redis ---------------------------------------------------------------------

func redisStatusServer(t *testing.T) *observed {
	return serveObserved(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			// HELLO is refused (the client falls back to RESP2); any other command gets a status reply.
			for _, cmd := range strings.Split(string(buf[:n]), "*")[1:] {
				if strings.Contains(strings.ToUpper(cmd), "HELLO") {
					_, _ = c.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
				} else {
					_, _ = c.Write([]byte("+OK\r\n"))
				}
			}
		}
	})
}

func TestRedisExecutor_PanicInCommandClosesDialedConn(t *testing.T) {
	o := redisStatusServer(t)
	raw := NewRedisExecutor("rd", "redis://admin:hunter2@"+o.hostPort()+"/0", []string{"app_"})
	// Inside the library's connection setup, on the caller's goroutine, after the dial.
	raw.configure = func(opt *redis.Options) {
		opt.OnConnect = func(context.Context, *redis.Conn) error { panic(panicValue) }
	}
	logs, err := rotateContained(t, raw, "rd")
	assertRotateContained(t, "rd", err, logs, o)
}

// ---- mongodb -------------------------------------------------------------------

// mongoServer answers every OP_MSG with a hello-shaped document ({ok: 1} plus the
// handshake fields), which satisfies both the handshake and a command.
func mongoServer(t *testing.T) *observed {
	reply := mustMarshal(t, bson.D{
		{Key: "ismaster", Value: true},
		{Key: "isWritablePrimary", Value: true},
		{Key: "minWireVersion", Value: int32(0)},
		{Key: "maxWireVersion", Value: int32(17)},
		{Key: "maxBsonObjectSize", Value: int32(16 * 1024 * 1024)},
		{Key: "maxMessageSizeBytes", Value: int32(48 * 1024 * 1024)},
		{Key: "maxWriteBatchSize", Value: int32(100000)},
		{Key: "ok", Value: float64(1)},
	})
	return serveObserved(t, func(c net.Conn) {
		for {
			hdr := make([]byte, 16)
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			total := int(binary.LittleEndian.Uint32(hdr[0:4]))
			if total < 16 {
				return
			}
			if _, err := io.CopyN(io.Discard, c, int64(total-16)); err != nil {
				return
			}
			body := append([]byte{0, 0, 0, 0, 0}, reply...) // flagBits, section kind 0, document
			out := make([]byte, 16, 16+len(body))
			binary.LittleEndian.PutUint32(out[0:4], uint32(16+len(body)))
			binary.LittleEndian.PutUint32(out[4:8], 1)
			copy(out[8:12], hdr[4:8]) // responseTo = the request's id
			binary.LittleEndian.PutUint32(out[12:16], 2013)
			if _, err := c.Write(append(out, body...)); err != nil {
				return
			}
		}
	})
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := bson.Marshal(v)
	if err != nil {
		t.Fatalf("bson.Marshal: %v", err)
	}
	return b
}

func TestMongoExecutor_PanicInCommandClosesDialedConn(t *testing.T) {
	o := mongoServer(t)
	raw := NewMongoExecutor("mg", "mongodb://"+o.hostPort()+"/admin?directConnection=true&serverSelectionTimeoutMS=5000", []string{"app_"})
	raw.configure = func(opts *options.ClientOptions) {
		opts.SetMonitor(&event.CommandMonitor{
			Started: func(_ context.Context, e *event.CommandStartedEvent) {
				if e.CommandName == "updateUser" { // on the caller's goroutine, after the handshake
					panic(panicValue)
				}
			},
		})
	}
	logs, err := rotateContained(t, raw, "mg")
	assertRotateContained(t, "mg", err, logs, o)
}
