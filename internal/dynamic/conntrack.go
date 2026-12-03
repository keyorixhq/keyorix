package dynamic

import (
	"context"
	"errors"
	"net"
	"sync"
)

// DialFunc is the dial hook shape of database drivers (mysql.Config.DialFunc).
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// DialerFunc adapts a DialFunc to the DialContext method form (mongo options.ContextDialer).
type DialerFunc DialFunc

// DialContext calls f.
func (f DialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// ConnTracker records the connections a database driver dials so the caller can close
// them when the driver panics. A driver that panics inside a ping or statement never
// hands its connection back to database/sql, and sql.DB.Close closes only idle
// connections, so the dialed socket would stay open until the target drops it. The
// containment around an engine or executor (Contain, rotation.NewManager) turns the
// panic into a typed error; the tracker releases what the panic left behind.
//
// The zero value is ready to use and a nil *ConnTracker is a no-op, so call sites that
// do not need release pass nil. Wrap returns the dialed connection unchanged (no
// wrapper type), so interfaces the driver probes on it, such as syscall.Conn, survive.
// Connections the driver already closed stay in the list; closing them again is
// harmless, and a tracker lives for one admin operation.
type ConnTracker struct {
	mu     sync.Mutex
	conns  []net.Conn
	closed bool
}

var errTrackerClosed = errors.New("dynamic: connection tracker closed")

// Wrap returns a dial function that records every connection next returns. After
// CloseAll it refuses to dial: a connection opened by a panicking call's cleanup (for
// example a DROP USER on a fresh connection) must not outlive the release. next is the
// already guarded dial function; Wrap never builds a dialer of its own (a nil next, or a
// nil tracker, is returned unchanged).
func (t *ConnTracker) Wrap(next DialFunc) DialFunc {
	if t == nil || next == nil {
		return next
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := next(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			_ = conn.Close()
			return nil, errTrackerClosed
		}
		t.conns = append(t.conns, conn)
		t.mu.Unlock()
		return conn, nil
	}
}

// CloseAll closes every recorded connection. Errors are ignored: the driver may have
// closed a connection already, and there is nothing to do about one that fails.
func (t *ConnTracker) CloseAll() {
	if t == nil {
		return
	}
	t.mu.Lock()
	conns := t.conns
	t.conns, t.closed = nil, true
	t.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// ReleaseOnPanic returns a function to defer: when a panic unwinds through it, it
// closes every tracked connection and re-panics with the original value, so Contain
// still logs it redacted and returns the typed error. Without a panic it does nothing
// (the normal path closes through sql.DB.Close). Defer it before the connection is
// opened, so a panic while opening is covered too.
func (t *ConnTracker) ReleaseOnPanic() func() {
	return func() {
		r := recover()
		if r == nil {
			return
		}
		t.CloseAll()
		panic(r)
	}
}
