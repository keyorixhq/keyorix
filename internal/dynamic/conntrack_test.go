package dynamic

import (
	"context"
	"net"
	"testing"
)

func TestConnTracker_ReleaseOnPanicClosesAndRepanics(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	tr := &ConnTracker{}
	dial := tr.Wrap(func(context.Context, string, string) (net.Conn, error) { return a, nil })
	got, err := dial(context.Background(), "tcp", "x")
	if err != nil || got != a {
		t.Fatalf("Wrap must hand back the dialed conn unchanged: %v %v", got, err)
	}

	func() {
		defer func() {
			if r := recover(); r != "boom" {
				t.Fatalf("original panic value must propagate, got %v", r)
			}
		}()
		defer tr.ReleaseOnPanic()()
		panic("boom")
	}()

	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("peer still open after a panic unwound through ReleaseOnPanic")
	}
	if _, err := dial(context.Background(), "tcp", "x"); err == nil {
		t.Fatal("a released tracker must refuse new dials")
	}
}

func TestConnTracker_NoPanicLeavesConnsAndNilIsNoop(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	tr := &ConnTracker{}
	_, _ = tr.Wrap(func(context.Context, string, string) (net.Conn, error) { return a, nil })(context.Background(), "tcp", "x")
	func() { defer tr.ReleaseOnPanic()() }()
	go func() { _, _ = b.Write([]byte{1}) }()
	if _, err := a.Read(make([]byte, 1)); err != nil {
		t.Fatalf("a call that did not panic must not close tracked conns: %v", err)
	}

	var nilTr *ConnTracker
	nilTr.CloseAll()
	func() { defer nilTr.ReleaseOnPanic()() }()
	if nilTr.Wrap(nil) != nil {
		t.Fatal("nil tracker must return next unchanged")
	}
}
