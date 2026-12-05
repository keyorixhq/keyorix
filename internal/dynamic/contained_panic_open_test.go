package dynamic

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// DBCLIENT-SEAMS-NOV-1 item 1: a client-library panic that unwinds before the engine
// holds the client (or after the library took a connection the caller's defers cannot
// reach) must still close the connection the library dialed. contained_panic_sites_test.go
// covers a panic after the client is in the caller's hands, where its own deferred Close
// runs; these tests cover the gap ConnTracker closes (see openMySQLAdmin, #4831).
//
// Each test hands Issue (through the Issue-only seam variable) an opener that calls the
// production connect function with the tracker Issue passes it, lets it connect to a
// loopback server, then panics before returning the client: the shape of a library panic
// during open, after the dial. The check is on the server side: it must see the client
// close the connection. The control tests run the same opener with no tracker, and with a
// tracker nothing releases, and require the connection to stay open; the opener retains
// the client either way, so a passing check can be neither a server that closes by itself
// nor the GC finalizer closing a leaked client.

// leakWait is how long the control waits for a close that must not come. It is well under
// the 5 s idle deadline of serveObserved, which does not count as a client close.
const leakWait = 400 * time.Millisecond

func assertConnStaysOpen(t *testing.T, clientClosed <-chan struct{}) {
	t.Helper()
	// Force the GC the full tier delivers by chance: a leaked client that is not retained
	// has its socket closed by the netFD finalizer, which is not a release by the tracker.
	for range 3 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-clientClosed:
		t.Error("control: the connection was closed with no tracker; the test cannot tell a release from a server-side close")
	case <-time.After(leakWait):
	}
}

// openThenPanic runs open with tr (nil, or a tracker nothing ever releases) and swallows
// its panic: the control.
func openThenPanic(t *testing.T, open func(*ConnTracker), tr *ConnTracker) {
	t.Helper()
	defer func() {
		if r := recover(); r != sitePanicValue {
			t.Fatalf("control opener: want the injected panic, got %v", r)
		}
	}()
	open(tr)
}

// retainClient keeps the client the opener leaks reachable until the test ends, in every
// case (tracked or not). The leaked client is garbage the moment the opener panics, and a
// GC cycle (any other test's allocations will do, which is why this only failed in the
// full tier) runs the netFD finalizer, which closes the socket: the server then sees a
// close that is not a release by the tracker. Retained, the tracker's release is the only
// thing that can close the socket, so the positive checks cannot pass without it.
func retainClient(t *testing.T, closeFn func()) {
	t.Helper()
	t.Cleanup(closeFn)
}

// ---- postgres ------------------------------------------------------------------

func postgresOpenThenPanic(t *testing.T, addr string) func(*ConnTracker) {
	return func(tr *ConnTracker) {
		cfg, err := pgx.ParseConfig("postgres://u:p@" + addr + "/db?sslmode=disable")
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := connectPostgres(ctx, cfg, true, tr)
		if err != nil {
			t.Fatalf("connectPostgres: %v", err)
		}
		retainClient(t, func() { _ = conn.Close(context.Background()) })
		panic(sitePanicValue)
	}
}

func postgresStartupServer(t *testing.T) (addr string, closed <-chan struct{}) {
	authOKReady := append([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}, 'Z', 0, 0, 0, 5, 'I')
	return serveObserved(t, func(c net.Conn, first bool, _ []byte) {
		if first {
			_, _ = c.Write(authOKReady)
		}
	})
}

func TestPostgresIssue_PanicDuringOpenClosesDialedConn(t *testing.T) {
	addr, closed := postgresStartupServer(t)
	orig := dialPostgresAdmin
	t.Cleanup(func() { dialPostgresAdmin = orig })
	dialPostgresAdmin = func(_ context.Context, _ string, _ bool, _ sqlTransportPolicy, tr *ConnTracker) (*pgx.Conn, error) {
		postgresOpenThenPanic(t, addr)(tr)
		return nil, nil
	}
	logs := captureLog(t)
	eng, err := issueThroughContain(t, "postgres")
	assertSiteContained(t, eng, err, logs, closed)
}

// Revoke dials through its own seam (dialPostgresForRevoke rewrites the admin_dsn);
// this pins that it is tracked like Issue's.
func TestPostgresRevoke_PanicDuringOpenClosesDialedConn(t *testing.T) {
	addr, closed := postgresStartupServer(t)
	orig := dialPostgresRevokeAdmin
	t.Cleanup(func() { dialPostgresRevokeAdmin = orig })
	dialPostgresRevokeAdmin = func(_ context.Context, _ string, _ bool, _ sqlTransportPolicy, tr *ConnTracker) (*pgx.Conn, error) {
		postgresOpenThenPanic(t, addr)(tr)
		return nil, nil
	}
	logs := captureLog(t)
	eng, err := New("postgres", true, true)
	if err != nil {
		t.Fatalf("New(postgres): %v", err)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic reached the caller of the contained postgres engine: %v", r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err = eng.Revoke(ctx, sitePanicDSN, "kx_dyn_x")
	}()
	assertSiteContainedOp(t, eng, "Revoke", err, logs, closed)
}

func TestPostgresOpen_PanicWithoutTrackerLeavesConnOpen(t *testing.T) {
	addr, closed := postgresStartupServer(t)
	openThenPanic(t, postgresOpenThenPanic(t, addr), nil)
	assertConnStaysOpen(t, closed)
}

// A tracker nothing releases must leave the connection open too: only a release closes it.
func TestPostgresOpen_PanicWithUnreleasedTrackerLeavesConnOpen(t *testing.T) {
	addr, closed := postgresStartupServer(t)
	openThenPanic(t, postgresOpenThenPanic(t, addr), &ConnTracker{})
	assertConnStaysOpen(t, closed)
}

// ---- mongodb -------------------------------------------------------------------

func mongoOpenThenPanic(t *testing.T, uri string) func(*ConnTracker) {
	uri = strings.Replace(uri, "127.0.0.1", "localhost", 1) // see redisOpenThenPanic
	return func(tr *ConnTracker) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		client, err := connectMongoTracked(ctx, uri, true, true, tr)
		if err != nil {
			t.Fatalf("connectMongoTracked: %v", err)
		}
		retainClient(t, func() { _ = client.Disconnect(context.Background()) })
		panic(sitePanicValue)
	}
}

func TestMongoIssue_PanicDuringOpenClosesDialedConn(t *testing.T) {
	uri, closed := serveFakeMongoObserved(t)
	orig := connectMongoAdmin
	t.Cleanup(func() { connectMongoAdmin = orig })
	connectMongoAdmin = func(_ context.Context, _ string, _, _ bool, tr *ConnTracker) (*mongo.Client, error) {
		mongoOpenThenPanic(t, uri)(tr)
		return nil, nil
	}
	logs := captureLog(t)
	eng, err := issueThroughContain(t, "mongodb")
	assertSiteContained(t, eng, err, logs, closed)
}

func TestMongoOpen_PanicWithoutTrackerLeavesConnOpen(t *testing.T) {
	uri, closed := serveFakeMongoObserved(t)
	openThenPanic(t, mongoOpenThenPanic(t, uri), nil)
	assertConnStaysOpen(t, closed)
}

func TestMongoOpen_PanicWithUnreleasedTrackerLeavesConnOpen(t *testing.T) {
	uri, closed := serveFakeMongoObserved(t)
	openThenPanic(t, mongoOpenThenPanic(t, uri), &ConnTracker{})
	assertConnStaysOpen(t, closed)
}

// ---- redis ---------------------------------------------------------------------

func redisOpenThenPanic(t *testing.T, addr string) func(*ConnTracker) {
	return func(tr *ConnTracker) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// "localhost", not the listener's IP: the plaintext warning logs the host, and
		// assertSiteContained treats the loopback IP as a leak.
		client, err := connectRedisTracked(ctx, "redis://"+localhostAddr(addr)+"/0", true, true, tr)
		if err != nil {
			t.Fatalf("connectRedisTracked: %v", err)
		}
		retainClient(t, func() { _ = client.Close() })
		panic(sitePanicValue)
	}
}

// redisPongServer refuses HELLO (the client falls back to RESP2) and answers any other
// command with a status reply, which satisfies PING and the identity handshake alike.
func redisPongServer(t *testing.T) (addr string, closed <-chan struct{}) {
	return serveObserved(t, func(c net.Conn, _ bool, chunk []byte) {
		for _, cmd := range strings.Split(string(chunk), "*")[1:] {
			if strings.Contains(strings.ToUpper(cmd), "HELLO") {
				_, _ = c.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
			} else {
				_, _ = c.Write([]byte("+PONG\r\n"))
			}
		}
	})
}

func localhostAddr(loopback string) string {
	_, port, _ := net.SplitHostPort(loopback)
	return "localhost:" + port
}

func TestRedisIssue_PanicDuringOpenClosesDialedConn(t *testing.T) {
	addr, closed := redisPongServer(t)
	orig := connectRedisAdmin
	t.Cleanup(func() { connectRedisAdmin = orig })
	connectRedisAdmin = func(_ context.Context, _ string, _, _ bool, tr *ConnTracker) (*redis.Client, error) {
		redisOpenThenPanic(t, addr)(tr)
		return nil, nil
	}
	logs := captureLog(t)
	eng, err := issueThroughContain(t, "redis")
	assertSiteContained(t, eng, err, logs, closed)
}

func TestRedisOpen_PanicWithoutTrackerLeavesConnOpen(t *testing.T) {
	addr, closed := redisPongServer(t)
	openThenPanic(t, redisOpenThenPanic(t, addr), nil)
	assertConnStaysOpen(t, closed)
}

func TestRedisOpen_PanicWithUnreleasedTrackerLeavesConnOpen(t *testing.T) {
	addr, closed := redisPongServer(t)
	openThenPanic(t, redisOpenThenPanic(t, addr), &ConnTracker{})
	assertConnStaysOpen(t, closed)
}
