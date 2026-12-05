package netutil

// guard_bounds_test.go pins the exact bound of each limit and each refusal path in
// the hostile-server guards (mysqlguard.go, mysqlguard_tls.go, respguard.go): one
// case per boundary, so that moving a bound by one, or turning a comparison, fails
// here rather than only in the fuzzers (MUTANT-FLOORS-DEC-1).

import (
	"context"
	"crypto/tls"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// --- MySQL scanner --------------------------------------------------------------

// A payload that arrives in two reads, followed in the second read by the next packet:
// the scanner must consume exactly the rest of the first packet and judge the next one.
func TestMySQLScannerPacketEndInsideAFeed(t *testing.T) {
	p1 := myPkt(1, myOKStatus(0x0008)) // OK with more results: the next packet is a header
	p2 := myPkt(1, myLenEnc(5_000_000))
	for cut := 5; cut < len(p1); cut++ { // header plus at least one payload byte, not all of it
		sc := newMySQLScanner(MySQLLimits{})
		for _, e := range session(myCmd()) {
			if err := sc.feed(e.server, e.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := sc.feed(true, p1[:cut]); err != nil {
			t.Fatalf("cut %d: first part: %v", cut, err)
		}
		err := sc.feed(true, append(append([]byte{}, p1[cut:]...), p2...))
		if !errors.Is(err, ErrMySQLLimit) {
			t.Fatalf("cut %d: the packet that follows the split one was not judged: err = %v", cut, err)
		}
	}
}

// A command whose head completed in one write and whose payload ends in a later one
// must not arm the scanner a second time: the server's reply in between already used
// the arming.
func TestMySQLScannerCommandTailDoesNotRearm(t *testing.T) {
	sc := newMySQLScanner(MySQLLimits{})
	for _, e := range session() {
		if err := sc.feed(e.server, e.data); err != nil {
			t.Fatal(err)
		}
	}
	cmd := myCmd().data
	if err := sc.feed(false, cmd[:5]); err != nil { // header and the command byte
		t.Fatal(err)
	}
	if err := sc.feed(true, myHeader(1).data); err != nil { // the response, judged and done
		t.Fatal(err)
	}
	if err := sc.feed(false, cmd[5:]); err != nil { // the rest of the command text
		t.Fatal(err)
	}
	if err := sc.feed(true, myHeader(5_000_000).data); err != nil {
		t.Fatalf("a second server packet after one response was judged as a header: %v", err)
	}
}

// An empty packet has no payload to skip: the frame must be ready for the next header.
func TestMySQLScannerEmptyPacketLeavesNoPayloadState(t *testing.T) {
	sc := newMySQLScanner(MySQLLimits{})
	for _, e := range session() {
		if err := sc.feed(e.server, e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := sc.feed(false, myPkt(0, nil)); err != nil {
		t.Fatal(err)
	}
	if sc.c.inPkt {
		t.Fatal("an empty packet left the frame inside a payload")
	}
	if !sc.armed {
		t.Fatal("an empty command packet must arm the scanner")
	}
}

// An ERR packet of exactly the length its SQL state needs (marker, '#', five state
// bytes after the two-byte code) is complete.
func TestMySQLScannerErrorPacketExactLength(t *testing.T) {
	full := []byte{0xff, 0x15, 0x04, '#', '4', '2', '0', '0', '0'}
	if err := runMySQL(session(myCmd(), myRaw(full)), 0, MySQLLimits{}); err != nil {
		t.Fatalf("complete 9-byte ERR packet refused: %v", err)
	}
	if err := runMySQL(session(myCmd(), myRaw(full[:8])), 0, MySQLLimits{}); !errors.Is(err, ErrMySQLLimit) {
		t.Fatalf("8-byte ERR packet with a SQL state marker: err = %v, want ErrMySQLLimit", err)
	}
}

// --- TLS termination ------------------------------------------------------------

// stalledTLSGuard returns a guarded connection that has sent its SSLRequest to a server
// that never answers: the termination exists, its handshake never completes, and nothing
// consumes what the driver writes.
func stalledTLSGuard(t *testing.T) *mysqlGuardConn {
	t.Helper()
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, b) }()
	gc := &mysqlGuardConn{Conn: a, up: &tls.Config{InsecureSkipVerify: true}, sc: newMySQLScanner(MySQLLimits{})} // #nosec G402 -- never connects
	t.Cleanup(func() { _ = gc.Close(); _ = b.Close() })
	if _, err := gc.Write(myResponse(0x820d|0x800, 32).data); err != nil {
		t.Fatalf("SSLRequest: %v", err)
	}
	if gc.terminated() == nil {
		t.Fatal("the SSLRequest did not start a TLS termination")
	}
	return gc
}

// A read the termination cannot satisfy ends at the read deadline with a timeout error,
// not with an empty successful read.
func TestMySQLGuardTLSReadHonoursDeadline(t *testing.T) {
	gc := stalledTLSGuard(t)
	_ = gc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	start := time.Now()
	n, err := gc.Read(make([]byte, 64))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read = (%d, %v), want (0, deadline exceeded)", n, err)
	}
	if time.Since(start) < 100*time.Millisecond {
		t.Fatalf("Read returned after %v, before its deadline", time.Since(start))
	}
}

// The driver's ciphertext buffer holds mysqlTermMaxPending bytes: a write that arrives
// when it is full waits for room (here: until its deadline), one that arrives with room
// left is taken whole.
func TestMySQLGuardTLSWriteWaitsWhenBufferIsFull(t *testing.T) {
	gc := stalledTLSGuard(t)
	_ = gc.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
	big := make([]byte, mysqlTermMaxPending)
	if n, err := gc.Write(big); n != len(big) || err != nil {
		t.Fatalf("write into an empty buffer = (%d, %v), want (%d, nil)", n, err, len(big))
	}
	n, err := gc.Write([]byte{1})
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write into a full buffer = (%d, %v), want (0, deadline exceeded)", n, err)
	}
}

// When the server goes away inside an established TLS session, the driver's next
// exchange fails instead of spinning on the dead upstream.
func TestMySQLGuardTLSServerGoneEndsTheRead(t *testing.T) {
	srv := myServerTLS(t)
	var serverSide net.Conn
	dial := func(context.Context, string, string) (net.Conn, error) {
		cli, s := net.Pipe()
		serverSide = s
		go myServeOpts(s, myServerOpts{tls: srv}, nil)
		return cli, nil
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "tcp", "fake:3306"
	cfg.ReadTimeout, cfg.WriteTimeout = 5*time.Second, 5*time.Second
	cfg.Logger = &myLogSink{}
	cfg.DialFunc, cfg.TLS = MySQLGuardDialerTLS(dial, &tls.Config{InsecureSkipVerify: true}, MySQLLimits{}) // #nosec G402 -- the test's own server
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := connector.Connect(ctx)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = serverSide.Close()
	done := make(chan error, 1)
	go func() { done <- conn.(driver.Pinger).Ping(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ping succeeded against a closed server")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("ping did not return after the server closed the connection")
	}
}

// --- RESP scanner ---------------------------------------------------------------

func TestRESPScannerLineCapIsInclusive(t *testing.T) {
	l := RESPLimits{MaxDeclaredBytes: 1 << 20, MaxLineBytes: 64}
	// The type byte, the text and the CR count towards the line: 1 + 62 + 1 = 64.
	if err := feedChunks(l, []byte("+"+strings.Repeat("a", 62)+"\r\n"), nil); err != nil {
		t.Fatalf("a line of exactly MaxLineBytes: %v", err)
	}
	if err := feedChunks(l, []byte("+"+strings.Repeat("a", 63)+"\r\n"), nil); !errors.Is(err, ErrRESPLimit) {
		t.Fatalf("a line of MaxLineBytes+1: err = %v, want ErrRESPLimit", err)
	}
}

func TestRESPScannerNumberSaturation(t *testing.T) {
	l := RESPLimits{MaxDeclaredBytes: 1 << 62}
	at := strconv.FormatInt(respNumSaturate, 10)
	if err := feedChunks(l, []byte("$"+at+"\r\n"), nil); err != nil {
		t.Fatalf("announced length equal to the saturation point, within the budget: %v", err)
	}
	over := strconv.FormatInt(respNumSaturate+1, 10)
	if err := feedChunks(l, []byte("$"+over+"\r\n"), nil); !errors.Is(err, ErrRESPLimit) {
		t.Fatalf("announced length past the saturation point: err = %v, want ErrRESPLimit", err)
	}
}

func TestRESPScannerBudgetBoundaries(t *testing.T) {
	l := RESPLimits{MaxDeclaredBytes: 1000}
	pass := func(name, in string) {
		t.Helper()
		if err := feedChunks(l, []byte(in), nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	fail := func(name, in string) {
		t.Helper()
		if err := feedChunks(l, []byte(in), nil); !errors.Is(err, ErrRESPLimit) {
			t.Fatalf("%s: err = %v, want ErrRESPLimit", name, err)
		}
	}
	pass("bulk of exactly the budget", "$1000\r\n")
	fail("bulk of the budget plus one", "$1001\r\n")
	pass("array of exactly the budget", "*62\r\n") // 62*16 = 992
	fail("array over the budget", "*63\r\n")
	body := func(n int) string { return strings.Repeat("x", n) + "\r\n" }
	pass("two bulks that add up to the budget", "$600\r\n"+body(600)+"$400\r\n")
	fail("two bulks one byte over the budget", "$600\r\n"+body(600)+"$401\r\n")
}

// finishHeader must reject a length whose weight would overflow int64 on its own,
// without relying on the later budget comparison (the saturation flag is the other
// guard against that, and it is not set here).
func TestRESPFinishHeaderRejectsOverflowingWeight(t *testing.T) {
	s := newRESPScanner(RESPLimits{})
	s.typ, s.n = '*', 1<<62
	if _, err := s.finishHeader(); !errors.Is(err, ErrRESPLimit) {
		t.Fatalf("finishHeader on a length whose weight overflows: err = %v, want ErrRESPLimit", err)
	}
}

// A bulk body split across reads is skipped by exactly its announced length, and the
// scanner is back at a type byte when it ends.
func TestRESPScannerBodySplitAcrossFeeds(t *testing.T) {
	l := RESPLimits{}
	s := newRESPScanner(l)
	for i, part := range []string{"$5\r\nab", "c", "de\r\n"} {
		if err := s.feed([]byte(part)); err != nil {
			t.Fatalf("part %d: %v", i, err)
		}
	}
	if s.st != rsType || s.skip != 0 {
		t.Fatalf("after the whole body: state %d skip %d, want a type byte", s.st, s.skip)
	}
	if err := s.feed([]byte("?")); !errors.Is(err, ErrRESPLimit) {
		t.Fatalf("a byte after the body: err = %v, want the unknown type byte refused", err)
	}

	// A body that starts after other bytes in the same read (the offset must not count
	// towards what is left of it).
	s = newRESPScanner(l)
	if err := s.feed([]byte("+OK\r\n$5\r\nab")); err != nil {
		t.Fatal(err)
	}
	if s.st != rsBody || s.skip != 5 {
		t.Fatalf("after a partial body: state %d skip %d, want body with 5 left", s.st, s.skip)
	}
	if err := s.feed([]byte("cde\r\n?")); !errors.Is(err, ErrRESPLimit) {
		t.Fatalf("the byte after the completed body: err = %v, want the unknown type byte refused", err)
	}
}

// A body that ends exactly with the read, and a header with no body, both leave the
// scanner at a type byte.
func TestRESPScannerStateAfterCompleteReplies(t *testing.T) {
	for _, in := range []string{"$3\r\nabc\r\n", "*2\r\n", "$0\r\n\r\n", "$-1\r\n"} {
		s := newRESPScanner(RESPLimits{})
		if err := s.feed([]byte(in)); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if s.st != rsType {
			t.Fatalf("%q: state %d, want a type byte", in, s.st)
		}
	}
}

// A read error from the server inside an established TLS session ends the driver's
// read; it is not retried on the dead upstream.
func TestMySQLGuardTLSUpstreamReadErrorEndsTheRead(t *testing.T) {
	srv := myServerTLS(t)
	a, b := net.Pipe()
	next := func(context.Context, string, string) (net.Conn, error) { return a, nil }
	dial, driverTLS := MySQLGuardDialerTLS(next, &tls.Config{InsecureSkipVerify: true}, MySQLLimits{}) // #nosec G402 -- the test's own server
	conn, err := dial(context.Background(), "tcp", "x")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = b.Close() })
	go func() {
		if _, err := io.ReadFull(b, make([]byte, 4+mysqlSSLReqLen)); err != nil {
			return
		}
		s := tls.Server(b, srv)
		if s.Handshake() != nil {
			return
		}
		_ = b.Close() // no close_notify: the upstream read fails
	}()
	if _, err := conn.Write(myResponse(0x820d|0x800, mysqlSSLReqLen).data); err != nil {
		t.Fatal(err)
	}
	drv := tls.Client(conn, driverTLS)
	if err := drv.Handshake(); err != nil {
		t.Fatalf("driver-side handshake: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := drv.Read(buf); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read ended without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the driver's read did not end after the server closed the connection")
	}
}

// The weight of a length near the top of the int64 range overflows when multiplied; the
// ceiling check on the length alone must refuse it even under a very large budget.
func TestRESPFinishHeaderRejectsOverflowingWeightUnderHugeBudget(t *testing.T) {
	s := newRESPScanner(RESPLimits{MaxDeclaredBytes: 1 << 58})
	s.typ, s.n = '*', 1<<60 // 16 * 2^60 wraps to 0
	if _, err := s.finishHeader(); !errors.Is(err, ErrRESPLimit) {
		t.Fatalf("finishHeader on a length whose weight wraps to zero: err = %v, want ErrRESPLimit", err)
	}
}
