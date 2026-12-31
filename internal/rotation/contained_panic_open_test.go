package rotation

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/keyorixhq/keyorix/internal/dynamic"
	"github.com/keyorixhq/keyorix/internal/testutil/logsink"
)

// DBCLIENT-SEAMS-NOV-1 item 1 (rotation side): the real conn() of the postgres executor
// (not the newConn seam, which replaces it) records what pgx dials, and closes it when a
// library panic unwinds before the connection is handed back. The test runs Rotate as core
// gets the executor (through NewManager, so contained) against a loopback server, injects
// the panic through the executor's configure hook, and checks:
//   - the caller gets *dynamic.EngineClientPanicError{name, Rotate}, not a panic;
//   - neither the error nor the log carries the DSN, host or panic value;
//   - the server sees the client close the connection.
//
// Only the postgres connect path needs this. A panic in a command, and any panic in the
// mongodb or redis executors, unwinds through Rotate's deferred Close/Disconnect, which
// already closes every connection the client dialed (measured in REVIEW-4935-DEEP-1).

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
	var buf logsink.Sink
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

// The control: the same AfterConnect panic through the newConn seam, which connects the
// way conn() did before the tracker. Nothing closes the connection, so the test above
// can only pass because of the tracker.
func TestPostgresExecutor_PanicWhileConnectingWithoutTrackerLeavesConnOpen(t *testing.T) {
	o := pgStartupServer(t)
	raw := NewPostgresExecutor("pg", "postgres://admin:hunter2@"+o.hostPort()+"/db?sslmode=disable", []string{"app_"})
	raw.newConn = func(ctx context.Context, dsn string) (pgConn, error) {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			return nil, err
		}
		cfg.AfterConnect = func(context.Context, *pgconn.PgConn) error { panic(panicValue) }
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return &pgxConn{c: c}, nil
	}
	_, err := rotateContained(t, raw, "pg")
	if _, ok := errors.AsType[*dynamic.EngineClientPanicError](err); !ok {
		t.Fatalf("want *dynamic.EngineClientPanicError, got %#v", err)
	}
	select {
	case <-o.closed:
		t.Error("control: the connection was closed with no tracker; the test cannot tell a release from a server-side close")
	case <-time.After(releaseWait):
	}
}
