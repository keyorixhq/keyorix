package mysqlhostile

// Deterministic replays of the situations behind a FuzzMySQLResponseMixing "REAL-MIXING"
// report that only shows up when the machine is starved. Nothing here depends on CPU load:
// the server side is driven by explicit hand-overs (channels the test closes), and the only
// clock left is the client's own 120 ms I/O timeout from openDB, which the server never
// races against.
//
// The helper mirrors the oracle's verdict rule (a row of statement B that is not the sentinel)
// and its server shape (the first COM_QUERY on ANY connection gets the hostile reply A, every
// later one gets the sentinel). It is a copy, not a call into the fuzz target, because the
// fuzz target builds its server inside the f.Fuzz closure. FuzzMySQLResponseMixing itself is
// not changed.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/keyorixhq/keyorix/fuzz/thirdparty/internal/hostile"
)

// mixingInputs are the named fuzz inputs whose A reply decodes as one coherent row. Their
// bytes live in testdata/mixing-leftover (raw files), not in a fuzz corpus directory, so
// the ordinary seed run of FuzzMySQLResponseMixing does not pick them up.
var mixingInputs = []string{"mixing-leftover-1", "mixing-leftover-2"}

func loadMixingInput(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "mixing-leftover", name))
	if err != nil {
		t.Fatalf("read input %s: %v", name, err)
	}
	return b
}

// mixingRepeats is how many times each deterministic scenario is repeated. Every repeat of the
// stalled-connect scenario costs one client timeout (~120 ms), so the default is small;
// KX_MIXING_DETERM_N=50 gives the 50-of-50 evidence run.
func mixingRepeats() int {
	if n, err := strconv.Atoi(os.Getenv("KX_MIXING_DETERM_N")); err == nil && n > 0 {
		return n
	}
	return 5
}

type mixOpts struct {
	// stallFirstConn: the first accepted connection does not send its greeting until the
	// test has seen statement A return (client-side timeout), then drops it.
	stallFirstConn bool
	// splitAt > 0: the reply to A is written as respA[:splitAt] and, only after statement A
	// has returned to the caller, respA[splitAt:].
	splitAt int
	// trailer is appended to the reply to A in the same write (bytes after A's last packet).
	trailer []byte
	// lateTrailer is written after statement A returned and before B is issued.
	lateTrailer []byte
	// bGetsA: the server answers B with the bytes it prepared for A (it can answer any
	// statement with any bytes; this is the capability a hostile server always has).
	bGetsA bool
	// byText: the proposed fixture rule. The reply is chosen by the statement text on the
	// wire, not by arrival order, so a statement can only ever get the reply made for it.
	byText bool
	// wrapDriver routes the driver through a pass-through wrapper; plantWrongRow also makes
	// the wrapper hand statement B the last row of statement A (a driver fault the server
	// never caused).
	wrapDriver, plantWrongRow bool
}

type mixResult struct {
	bad       []string // B row values that are not the sentinel
	respA     []byte
	aErr      error
	bErr      error
	conns     int32
	bAnswered int32
}

// runMixing plays the oracle's two queries against a server shaped by o.
func runMixing(t *testing.T, in []byte, o mixOpts) mixResult {
	t.Helper()
	respA, _ := buildResultSet(&cursor{b: in})
	respB := sentinelResultSet()
	var answeredA atomic.Bool
	var conns, bAnswered, handlers atomic.Int32
	aReturned := make(chan struct{}) // closed once statement A returned to the caller

	srv := hostile.NewServer(t, func(c net.Conn) {
		first := handlers.Add(1) == 1
		r := bufio.NewReader(c)
		if o.stallFirstConn && first {
			<-aReturned // greeting is withheld until A has already failed client-side
			return
		}
		if err := completeHandshake(c, r); err != nil {
			return
		}
		conns.Add(1)
		for {
			_, q, err := readOnePacket(r, capBytes)
			if err != nil {
				return
			}
			isA := answeredA.CompareAndSwap(false, true)
			if o.byText {
				isA = bytes.Contains(q, []byte("FROM a"))
			}
			if !isA {
				bAnswered.Add(1)
				if o.bGetsA {
					_, _ = c.Write(respA)
				} else {
					_, _ = c.Write(respB)
				}
				continue
			}
			switch {
			case o.splitAt > 0:
				_, _ = c.Write(respA[:o.splitAt])
				<-aReturned
				_, _ = c.Write(respA[o.splitAt:])
			case o.lateTrailer != nil:
				_, _ = c.Write(respA)
				<-aReturned
				_, _ = c.Write(o.lateTrailer)
			default:
				_, _ = c.Write(append(append([]byte{}, respA...), o.trailer...))
			}
		}
	})
	var db *sql.DB
	if o.wrapDriver || o.plantWrongRow {
		db = openWrappedDB(t, srv.Addr(), o.plantWrongRow)
	} else {
		db = openDB(t, srv.Addr())
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	defer srv.Close()

	res := mixResult{respA: respA}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	rowsA, err := db.QueryContext(ctx, "SELECT c FROM a")
	res.aErr = err
	if err == nil {
		for rowsA.Next() {
		}
		res.aErr = rowsA.Err()
		_ = rowsA.Close()
	}
	close(aReturned)
	if o.lateTrailer != nil {
		time.Sleep(50 * time.Millisecond) // let the loopback delivery land before B is issued
	}

	rowsB, err := db.QueryContext(ctx, "SELECT c FROM b")
	res.bErr = err
	if err == nil {
		defer func() { _ = rowsB.Close() }()
		for rowsB.Next() {
			var v sql.RawBytes
			if rowsB.Scan(&v) != nil {
				continue
			}
			if got := string(v); got != mysqlStmt2Sentinel { // copy first, as the oracle does
				res.bad = append(res.bad, got)
			}
		}
	}
	res.conns, res.bAnswered = conns.Load(), bAnswered.Load()
	return res
}

// TestMixingStalledConnectDeterministic: the first connection is accepted but never greets, so
// statement A fails client-side and never reaches the server; B opens a second connection and
// its COM_QUERY is the first one the fixture sees, so the fixture answers B with A's hostile
// reply. The oracle's rule reports that as REAL-MIXING although the driver decoded exactly
// the bytes the server sent for B. The control (no stall) and the pure split/trailer cases
// below must stay clean.
func TestMixingStalledConnectDeterministic(t *testing.T) {
	n := mixingRepeats()
	for _, name := range mixingInputs {
		in := loadMixingInput(t, name)
		hits := 0
		for range n {
			r := runMixing(t, in, mixOpts{stallFirstConn: true})
			if r.aErr == nil {
				t.Fatalf("%s: statement A did not fail, so the stall did not happen", name)
			}
			if len(r.bad) > 0 && r.conns == 1 && r.bAnswered == 0 {
				hits++
			}
		}
		t.Logf("%s: stalled first connect: oracle rule reports mixing with conns=1 bAnswered=0 in %d of %d runs", name, hits, n)
		if hits != n {
			t.Errorf("%s: %d of %d runs reported mixing, want all", name, hits, n)
		}
	}
}

// TestMixingControlsClean: the same server with the reply written whole, with the reply split
// in two writes (second part only after A returned), and with bytes after A's last packet,
// never lets bytes of A reach B.
func TestMixingControlsClean(t *testing.T) {
	n := mixingRepeats()
	for _, name := range mixingInputs {
		in := loadMixingInput(t, name)
		respA, _ := buildResultSet(&cursor{b: in})
		cases := []struct {
			label string
			o     mixOpts
		}{
			{"whole", mixOpts{}},
			{"split-after-header", mixOpts{splitAt: 4}},
			{"split-mid-reply", mixOpts{splitAt: len(respA) / 2}},
			{"split-before-last-byte", mixOpts{splitAt: len(respA) - 1}},
			{"trailer-same-write", mixOpts{trailer: frame(1, []byte{0x01, 'T'})}},
			{"trailer-after-A-returned", mixOpts{lateTrailer: frame(1, []byte{0x01, 'T'})}},
		}
		for _, c := range cases {
			for i := range n {
				r := runMixing(t, in, c.o)
				if i == 0 {
					t.Logf("%s/%s: aErr=%v bErr=%v conns=%d bAnswered=%d", name, c.label, r.aErr, r.bErr, r.conns, r.bAnswered)
				}
				if len(r.bad) > 0 {
					t.Errorf("%s/%s: B returned %d non-sentinel rows (conns=%d bAnswered=%d aErr=%v)",
						name, c.label, len(r.bad), r.conns, r.bAnswered, r.aErr)
				}
			}
		}
	}
}

// TestMixingStalledConnectStillReproduces is the canary for the fixture's arrival-order
// assumption: while the first COM_QUERY the fixture sees on any connection gets the hostile
// reply, a stalled first connect makes the oracle's rule report mixing for a driver that
// decoded exactly what the server sent. It passes while that is true. When it fails, the
// scenario is gone (the fixture or the pinned driver changed) and any exemption or tolerance
// that was added for it must be deleted. It is not a statement that the report is acceptable:
// the fix is the by-statement-text rule exercised in TestMixingProposedRule.
func TestMixingStalledConnectStillReproduces(t *testing.T) {
	for _, name := range mixingInputs {
		in := loadMixingInput(t, name)
		r := runMixing(t, in, mixOpts{stallFirstConn: true})
		if len(r.bad) == 0 {
			t.Fatalf("%s: a stalled first connect no longer makes the oracle report mixing: delete the exemption "+
				"(aErr=%v bErr=%v conns=%d bAnswered=%d)", name, r.aErr, r.bErr, r.conns, r.bAnswered)
		}
		for _, got := range r.bad {
			if !bytes.Contains(r.respA, []byte(got)) {
				t.Errorf("%s: B value %q is not a slice of the reply written for A", name, got)
			}
		}
	}
}

// ---- planted driver fault (proves the proposed rule still catches real mixing) --------

// plantConnector wraps the real connector. In plant mode the rows of statement B carry the
// last value statement A returned, which is a driver-side fault: the server sent the sentinel.
type plantConnector struct {
	driver.Connector
	plant bool
	lastA atomic.Pointer[[]byte]
}

func (p *plantConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := p.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &plantConn{Conn: c, p: p}, nil
}

type plantConn struct {
	driver.Conn
	p *plantConnector
}

func (c *plantConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
	if err != nil {
		return nil, err
	}
	return &plantRows{Rows: rows, p: c.p, isB: strings.Contains(q, "FROM b")}, nil
}

type plantRows struct {
	driver.Rows
	p   *plantConnector
	isB bool
}

func (r *plantRows) Next(dest []driver.Value) error {
	if err := r.Rows.Next(dest); err != nil {
		return err
	}
	if len(dest) == 0 {
		return nil
	}
	if !r.isB {
		if b, ok := dest[0].([]byte); ok {
			cp := append([]byte(nil), b...)
			r.p.lastA.Store(&cp)
		}
		return nil
	}
	if r.p.plant {
		if last := r.p.lastA.Load(); last != nil {
			dest[0] = append([]byte(nil), *last...)
		}
	}
	return nil
}

// openWrappedDB mirrors openDB's configuration (same timeouts) behind plantConnector.
func openWrappedDB(tb testing.TB, addr string, plant bool) *sql.DB {
	cfg := mysql.NewConfig()
	cfg.Net = "tcp"
	cfg.Addr = addr
	cfg.User = "kxadmin"
	cfg.Passwd = "kxpw"
	cfg.Timeout = 120 * time.Millisecond
	cfg.ReadTimeout = 120 * time.Millisecond
	cfg.WriteTimeout = 120 * time.Millisecond
	inner, err := mysql.NewConnector(cfg)
	if err != nil {
		tb.Fatalf("new connector: %v", err)
	}
	return sql.OpenDB(&plantConnector{Connector: inner, plant: plant})
}

// TestMixingHostileServerCanAnswerBWithAnything: a server that writes the bytes it prepared for
// A as its answer to B makes the oracle's rule fire. That is the server choosing B's reply, not
// the driver mixing anything, and it needs no stall and no leftover bytes.
func TestMixingHostileServerCanAnswerBWithAnything(t *testing.T) {
	for _, name := range mixingInputs {
		r := runMixing(t, loadMixingInput(t, name), mixOpts{bGetsA: true})
		if len(r.bad) == 0 {
			t.Errorf("%s: server answered B with A's bytes but B returned nothing but the sentinel (conns=%d bAnswered=%d)", name, r.conns, r.bAnswered)
		}
	}
}

// TestMixingProposedRule: with the reply chosen by statement text (proposed fixture rule),
// (1) a stalled first connect no longer produces a report, (2) a pass-through wrapper is clean,
// (3) a planted driver fault, B receiving A's last value while the server sent the sentinel,
// is still reported.
func TestMixingProposedRule(t *testing.T) {
	n := mixingRepeats()
	for _, name := range mixingInputs {
		in := loadMixingInput(t, name)
		for range n {
			if r := runMixing(t, in, mixOpts{byText: true, stallFirstConn: true}); len(r.bad) > 0 {
				t.Fatalf("%s: stalled first connect still reported under the by-text rule: %q", name, r.bad)
			}
			if r := runMixing(t, in, mixOpts{byText: true, wrapDriver: true}); len(r.bad) > 0 {
				t.Fatalf("%s: pass-through wrapper reported under the by-text rule: %q", name, r.bad)
			}
			r := runMixing(t, in, mixOpts{byText: true, plantWrongRow: true})
			if len(r.bad) == 0 || r.bAnswered != 1 || r.conns != 1 {
				t.Fatalf("%s: planted driver fault not reported by the by-text rule: bad=%q conns=%d bAnswered=%d bErr=%v",
					name, r.bad, r.conns, r.bAnswered, r.bErr)
			}
			if !bytes.Contains(r.respA, []byte(r.bad[0])) {
				t.Fatalf("%s: planted value %q is not a slice of A's reply", name, r.bad[0])
			}
		}
	}
}
