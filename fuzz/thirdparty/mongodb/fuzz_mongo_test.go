// Package mongofuzz drives the real go.mongodb.org/mongo-driver/v2 client against a
// hostile loopback server whose MongoDB wire-protocol replies (message framing,
// opCode, messageLength, OP_MSG sections and the BSON documents inside them) come
// from the fuzz input. The goal is to find defects in the driver's own response
// parser — wire-message reader + BSON decoder — reachable from the client's PUBLIC
// API only (Connect + Ping + RunCommand), with no Keyorix wrapper in the path.
//
// Keyorix pins go.mongodb.org/mongo-driver/v2 (version in go.mod). The client is
// used in internal/dynamic/mongodb.go to connect to an operator-configured target
// MongoDB and run createUser / dropUser; a compromised or malicious target can
// return arbitrary wire bytes, which is the surface fuzzed here.
//
// The fuzzer controls the reply to the connection handshake. Two modes:
//   - mode 0: the very first reply (to the driver's `hello`) is fuzzer bytes, so
//     the wire-header + OP_MSG + hello-reply BSON decode path is fuzzed directly.
//   - mode 1: the first reply is a canned VALID hello (built with the real
//     bson.Marshal), so the driver proceeds to SCRAM saslStart; every subsequent
//     reply is fuzzer bytes, fuzzing the sasl/command reply BSON path.
//
// ORACLES (and what each does NOT verify):
//
//	(a) no-panic / no-hang / bounded-memory. A panic fails the run. A hang is
//	    bounded by the context deadline + the driver's connect/selection/socket
//	    timeouts. Memory: the fuzzer-declared messageLength is clamped to
//	    maxWireLen, which bounds each wire READ; and the TotalAlloc delta of one
//	    interaction, minus perDialAlloc per TCP dial, must stay under allocCeiling
//	    (see allocOverBudget). It does NOT bound connection churn: the driver's
//	    heartbeat monitor reconnects with no backoff for the whole
//	    ServerSelectionTimeout after a malformed hello (KFZ-2026-130), so total
//	    allocation grows with host speed and is only scaled for, never limited,
//	    here. It also does NOT prove the driver self-bounds the outer length —
//	    that uncapped behaviour is probed once by TestWireLengthBound.
//
//	(b) canary. The client is given a secret canaryPassword via SCRAM credentials.
//	    SCRAM never puts the password on the wire, so any appearance of it in a
//	    returned error or in fmt of returned values is a real leak. Does NOT capture
//	    driver logs (the v2 driver's logger is off by default; no global sink).
//
//	(c) echo. Server-controlled text the server places into an error-document
//	    `errmsg` legitimately surfaces in the driver error — reported as the echo
//	    class, never a failure. Canary bytes are never sent as reply content, so an
//	    echo can never be a canary hit.
//
//	(d) ignored-read-error. Handled deterministically by TestTruncatedWireMessage:
//	    a reply whose messageLength exceeds the bytes sent, then EOF, must surface
//	    as an error, never a truncated success.
//
//	(e) heartbeat back-off. The driver's server monitor must not re-dial faster than its
//	    heartbeat interval: more than maxHeartbeatsPerInteraction failed heartbeats in one
//	    interaction fails the run (counted through the client's ServerMonitor). Oracle (a)
//	    only scales its budget by dials, so this is what actually bounds the churn it
//	    tolerates. The one known trigger, a hello reply with the OP_MSG moreToCome flag and an
//	    unparseable body (see knownMoreToComeFlood), is exempt from (e) and from the flat
//	    RESGUARD budget in the driver's default (auto) monitoring mode only;
//	    TestMoreToComeHeartbeatFloodStillReproduces fails when the driver stops flooding.
//	    FuzzMongoReply itself runs the driver in poll monitoring mode (fuzzMonitoringMode),
//	    where that trigger, which needs streaming, cannot occur: there the exemption is off, so
//	    (e) and the budget apply to every input and a flood is a new finding. The exemption and
//	    the canary stay for the deterministic tests, which use the driver default. Does NOT
//	    verify: the RTT monitor's own dials, the pool's dials, or a
//	    flood that stays under the bound.
package mongofuzz

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
)

func init() { runtime.GOMAXPROCS(2) }

const (
	canaryUsername = "kx-mongo-canary-user-7e1a9c"
	canaryPassword = "kxPASS-mongo-canary-9f3a1c7e5b2d4086-SECRET-do-not-leak"

	opMsg   = 2013
	opReply = 1

	// maxWireLen bounds every fuzzer-declared messageLength so a hostile length
	// cannot drive a giant allocation on this shared host. 64 KiB: large enough to
	// exercise the reader, small enough that a per-iteration worst case is cheap.
	maxWireLen = 1 << 16

	callWallBound = 2 * time.Second

	// allocCeiling is oracle (a)'s ceiling for allocation that is NOT attributable
	// to connection churn (see perDialAlloc): 32 MiB per interaction. It is a
	// sanity backstop, not a proof of boundedness.
	//
	// What it does NOT verify: connection churn per unit of time. With a malformed
	// hello reply the driver's heartbeat monitor reconnects with no backoff for the
	// whole ServerSelectionTimeout window (KFZ-2026-130: ~12k dials in 0.7 s on a
	// fast host), so total allocation grows with host speed. Oracle (a) scales its
	// budget by the dial count instead of bounding it; whether that reconnect loop
	// is a driver defect is tracked outside this file (see the PR / fuzz-corpus).
	// The outer wire length is clamped to maxWireLen, which bounds each READ, not
	// the number of connections.
	allocCeiling = 32 << 20

	// perDialAlloc is the fixed per-connection allocation budget (newConnection,
	// client metadata encode, hello handshake info, dial, topology compare).
	// Profiled and measured at 10,505-10,508 B per dial over 20 runs of
	// KFZ-2026-130 with the 5-byte body "20000" (10k-12.6k dials). That figure is
	// only the fixed part: the driver also allocates in proportion to the reply it
	// reads on each connection (perByteAlloc), so the per-dial cost is host
	// independent only for a given reply size. 12 KiB leaves ~14% margin on the
	// fixed part; a driver upgrade that raises it fails loudly here instead of
	// silently widening the budget.
	perDialAlloc = 12 << 10

	// perByteAlloc scales the budget by the bytes the client actually read from
	// the server across all dials. A larger reply behind the same invalid section
	// kind hits the same no-backoff reconnect path, and each connection then costs
	// a multiple of the reply length on top of perDialAlloc. Measured 2.016-2.498
	// B of allocation per byte read (35 runs at pad 8K/16K/32K/64K, honest
	// framing, per-size values identical across runs); 3 leaves 20% margin over
	// the maximum. What this does NOT verify: a planted allocation smaller than
	// (perByteAlloc - measured) x bytesRead is invisible on an interaction that
	// read a large reply; seeds and short replies keep the term negligible.
	perByteAlloc = 3
)

// allocOverBudget reports whether a TotalAlloc delta exceeds oracle (a)'s budget
// for an interaction that made dials TCP dials and read bytesRead bytes from the
// server, and returns that budget: allocCeiling + dials*perDialAlloc +
// bytesRead*perByteAlloc. Churn is only scaled for, never bounded, and the bytes
// term is bounded by what the server sent (each read is clamped to maxWireLen),
// so a planted allocation that does not come from reading still trips the
// ceiling.
func allocOverBudget(delta uint64, dials, bytesRead int64) (over bool, bound uint64) {
	bound = allocCeiling + uint64(max(dials, 0))*perDialAlloc + uint64(max(bytesRead, 0))*perByteAlloc
	return delta > bound, bound
}

// ---- wire-message construction ---------------------------------------------

// wireHeader builds a 16-byte MongoDB message header + body. The caller may then
// overwrite the leading messageLength to fuzz length handling.
func wireHeader(responseTo, opcode int32, body []byte) []byte {
	total := 16 + len(body)
	out := make([]byte, 16, total)
	binary.LittleEndian.PutUint32(out[0:], uint32(total))
	binary.LittleEndian.PutUint32(out[4:], 1) // our requestID
	binary.LittleEndian.PutUint32(out[8:], uint32(responseTo))
	binary.LittleEndian.PutUint32(out[12:], uint32(opcode))
	return append(out, body...)
}

// opMsgReply wraps a single BSON document as an OP_MSG kind-0 section reply.
func opMsgReply(responseTo int32, doc bson.D) []byte {
	raw, err := bson.Marshal(doc)
	if err != nil {
		panic(err)
	}
	body := make([]byte, 0, 5+len(raw))
	body = append(body, 0, 0, 0, 0) // flagBits
	body = append(body, 0)          // section kind 0 (body)
	body = append(body, raw...)
	return wireHeader(responseTo, opMsg, body)
}

// cannedHelloDoc is a minimal VALID hello reply so the driver accepts the server
// and proceeds to authentication (mode 1). Built with the real bson.Marshal.
func cannedHelloDoc() bson.D {
	return bson.D{
		{Key: "ok", Value: int32(1)},
		{Key: "isWritablePrimary", Value: true},
		{Key: "helloOk", Value: true},
		{Key: "minWireVersion", Value: int32(0)},
		{Key: "maxWireVersion", Value: int32(21)},
		{Key: "maxBsonObjectSize", Value: int32(16 * 1024 * 1024)},
		{Key: "maxMessageSizeBytes", Value: int32(48000000)},
		{Key: "maxWriteBatchSize", Value: int32(100000)},
		{Key: "logicalSessionTimeoutMinutes", Value: int32(30)},
		{Key: "connectionId", Value: int32(1)},
		{Key: "readOnly", Value: false},
	}
}

func clampWireLen(n int64) uint32 {
	if n < 0 || n > maxWireLen {
		return uint32(maxWireLen)
	}
	return uint32(n)
}

// buildFuzzReply assembles a wire-message reply from fuzzer-controlled opcode,
// length mode, and body bytes. The declared messageLength is clamped for host
// safety; lenMode lets the fuzzer declare more (amplification/truncation) or less
// than it sends.
func buildFuzzReply(opSel, lenMode byte, body []byte, responseTo int32) []byte {
	var opcode int32
	switch opSel % 3 {
	case 0:
		opcode = opMsg
	case 1:
		opcode = opReply
	default:
		opcode = int32(opSel) // garbage opcode
	}
	// Defensive host-safety clamp: an OP_REPLY numberReturned (int32 at body offset
	// 16: responseFlags[4] cursorID[8] startingFrom[4] numberReturned[4]) could, if
	// the driver pre-sizes a document slice from it, drive a huge allocation. Cap it.
	if opcode == opReply && len(body) >= 20 {
		if binary.LittleEndian.Uint32(body[16:20]) > maxWireLen {
			binary.LittleEndian.PutUint32(body[16:20], maxWireLen)
		}
	}
	full := wireHeader(responseTo, opcode, body)
	switch lenMode % 4 {
	case 0:
		// honest length — leave as computed
	case 1:
		binary.LittleEndian.PutUint32(full[0:], clampWireLen(1<<30)) // declare >> sent (clamped)
	case 2:
		binary.LittleEndian.PutUint32(full[0:], 16) // declare header-only
	case 3:
		binary.LittleEndian.PutUint32(full[0:], 0) // nonsense tiny length
	}
	return full
}

// ---- hostile loopback server -----------------------------------------------

type hostileServer struct {
	ln      net.Listener
	mode    byte
	opSel   byte
	lenMode byte
	body    []byte
	wg      sync.WaitGroup
}

func newHostileServer(t testingTB, mode, opSel, lenMode byte, body []byte) *hostileServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &hostileServer{ln: ln, mode: mode, opSel: opSel, lenMode: lenMode, body: body}
	s.wg.Add(1)
	go s.serve()
	return s
}

// testingTB is the minimal subset used so both *testing.T and *testing.F work.
type testingTB interface {
	Fatalf(string, ...any)
}

func (s *hostileServer) addr() string { return s.ln.Addr().String() }

func (s *hostileServer) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			if tcp, ok := c.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0) // avoid TIME_WAIT buildup on this shared host
			}
			_ = c.SetDeadline(time.Now().Add(callWallBound))
			msgIdx := 0
			for {
				reqID, err := readClientMessage(c)
				if err != nil {
					return
				}
				var reply []byte
				if s.mode%2 == 1 && msgIdx == 0 {
					reply = opMsgReply(reqID, cannedHelloDoc())
				} else {
					reply = buildFuzzReply(s.opSel, s.lenMode, s.body, reqID)
				}
				if _, err := c.Write(reply); err != nil {
					return
				}
				msgIdx++
				if msgIdx > 8 { // bound handshake round-trips
					return
				}
			}
		}(c)
	}
}

func (s *hostileServer) close() { _ = s.ln.Close(); s.wg.Wait() }

// readClientMessage reads one full MongoDB wire message and returns its requestID.
// The real driver sends well-formed small messages, but the read is bounded anyway.
func readClientMessage(c net.Conn) (int32, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, err
	}
	total := int(int32(binary.LittleEndian.Uint32(hdr[0:])))
	reqID := int32(binary.LittleEndian.Uint32(hdr[4:]))
	rem := total - 16
	if rem < 0 || rem > maxWireLen {
		// protocol-nonsense from the driver should not happen; bound and move on.
		return reqID, nil
	}
	if rem > 0 {
		if _, err := io.ReadFull(c, make([]byte, rem)); err != nil {
			return reqID, err
		}
	}
	return reqID, nil
}

// ---- client ----------------------------------------------------------------

// lingerDialer counts every TCP dial the driver makes during one interaction and
// every byte it reads back. Those are the units oracle (a) scales its allocation
// budget by: the driver's heartbeat monitor reconnects with no backoff, so
// allocation tracks dials, and each connection also allocates in proportion to
// the reply it reads.
type lingerDialer struct {
	dials     atomic.Int64
	bytesRead atomic.Int64
	// hbFailed counts ServerHeartbeatFailed events (see newHostileClient): the units oracle (e)
	// bounds. Dials alone cannot be bounded, the pool and the RTT monitor dial legitimately.
	hbFailed atomic.Int64
}

// countingConn adds every successful Read length to the dialer's bytesRead.
type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (d *lingerDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dials.Add(1)
	nd := net.Dialer{Timeout: 500 * time.Millisecond}
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	return &countingConn{Conn: c, n: &d.bytesRead}, nil
}

// fuzzMonitoringMode is the server-monitoring mode FuzzMongoReply runs the driver in. The
// driver default (auto) switches to streaming monitoring when the hello reply allows it, which
// starts the awaitable-hello loop and a separate RTT monitor goroutine. Their progress inside
// the coverage window follows the scheduler, not the input: over 6 replays of the same 300
// inputs 51 % of the coverage bits were unstable in auto mode and 3.9 % in poll mode (the
// FeedCoverage meters made no difference). Poll mode does not reach the streaming monitor or the
// moreToCome heartbeat flood (knownMoreToComeFlood); those stay covered by the deterministic
// tests, which keep the driver default through newHostileClient.
const fuzzMonitoringMode = options.ServerMonitoringModePoll

func newHostileClient(addr string, d *lingerDialer) (*mongo.Client, error) {
	return newHostileClientMode(addr, d, options.ServerMonitoringModeAuto)
}

func newHostileClientMode(addr string, d *lingerDialer, monitoring string) (*mongo.Client, error) {
	opts := options.Client().
		SetServerMonitoringMode(monitoring).
		SetHosts([]string{addr}).
		SetDirect(true).
		SetDialer(d).
		SetConnectTimeout(500 * time.Millisecond).
		SetServerSelectionTimeout(300 * time.Millisecond).
		SetTimeout(time.Second).
		SetServerMonitor(&event.ServerMonitor{
			ServerHeartbeatFailed: func(*event.ServerHeartbeatFailedEvent) { d.hbFailed.Add(1) },
		}).
		SetAuth(options.Credential{
			AuthMechanism: "SCRAM-SHA-256",
			AuthSource:    "admin",
			Username:      canaryUsername,
			Password:      canaryPassword,
			PasswordSet:   true,
		})
	return mongo.Connect(opts)
}

// maxHeartbeatsPerInteraction bounds failed server-monitor heartbeats in one interaction
// (oracle (e)). The monitor may not re-check faster than minHeartbeatFrequency (500 ms) and
// an interaction lasts at most callWallBound plus the server-selection wait, so a healthy
// driver makes about 2 to 6; the immediate-retry rules add a few. 25 leaves a wide margin
// while sitting two orders of magnitude below a flood (measured 1.7k to 4.2k per 0.7 s).
const maxHeartbeatsPerInteraction = 25

// knownMoreToComeFlood reports whether the fuzzer-controlled hello reply carries the OP_MSG
// moreToCome flag (flagBits bit 1, i.e. bit 0x02 of the first body byte), the one trigger of
// the driver's unthrottled heartbeat loop that is understood and reported upstream
// (mongo-driver v2.10.0, still reproducing on the pinned v2.11.0: with moreToCome set and a
// body that does not parse, the monitor treats the connection as streaming and re-dials
// without waiting for the heartbeat interval; ~4.5k dials/s, ~48 MB/s of allocation, indefinitely while the client lives;
// without the flag the same body gives 2 heartbeats). KFZ-2026-130's body "20000" is this
// case: its first byte '2' is 0x32. Only a reply that really reaches the driver as an
// OP_MSG (opSel%3 == 0) with honest framing (lenMode%4 == 0) on a mode that fuzzes the hello
// (mode even) can trigger it, so only those are exempt from oracle (e) and the RESGUARD
// budget: any other flood is still a finding. The flood needs streaming monitoring, so the
// exemption applies only when the driver may stream (every mode but poll): in poll mode a
// flood is a new driver defect and is never exempt. TestMoreToComeHeartbeatFloodStillReproduces
// fails when the driver is fixed, which is the cue to delete this exemption.
func knownMoreToComeFlood(monitoring string, mode, opSel, lenMode byte, body []byte) bool {
	if monitoring == options.ServerMonitoringModePoll {
		return false
	}
	return mode%2 == 0 && opSel%3 == 0 && lenMode%4 == 0 && len(body) > 0 && body[0]&0x02 != 0
}

func containsCanary(s string) bool {
	return strings.Contains(s, canaryPassword)
}

// drive runs one public-API interaction and returns the error plus a formatted view
// of any returned value. mode byte selects Ping vs a RunCommand.
func drive(ctx context.Context, c *mongo.Client, mode byte) (string, error) {
	switch mode % 2 {
	case 0:
		return "ping", c.Ping(ctx, nil)
	default:
		var res bson.M
		err := c.Database("admin").RunCommand(ctx, bson.D{{Key: "createUser", Value: "x"}, {Key: "pwd", Value: canaryPassword}, {Key: "roles", Value: bson.A{}}}).Decode(&res)
		return fmt.Sprintf("%+v", res), err
	}
}

// runInteraction performs one hostile exchange and runs oracles (a)+(b) with the driver's
// default monitoring mode. FuzzMongoReply uses runInteractionMode with fuzzMonitoringMode.
func runInteraction(t *testing.T, mode, opSel, lenMode, driveMode byte, body []byte) {
	t.Helper()
	runInteractionMode(t, options.ServerMonitoringModeAuto, mode, opSel, lenMode, driveMode, body)
}

func runInteractionMode(t *testing.T, monitoring string, mode, opSel, lenMode, driveMode byte, body []byte) {
	t.Helper()
	srv := newHostileServer(t, mode, opSel, lenMode, body)
	defer srv.close()

	dialer := &lingerDialer{}
	client, err := newHostileClientMode(srv.addr(), dialer, monitoring)
	if err != nil {
		// Connect only fails on invalid options, which are fixed here.
		t.Fatalf("connect: %v", err)
	}
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), time.Second)
		defer dcancel()
		_ = client.Disconnect(dctx)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), callWallBound)
	defer cancel()

	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	// Snapshot the counters next to the MemStats reads so the budget covers the
	// same window as the allocation delta (heartbeat dials between Connect and
	// here allocated before ms0 and must not widen the budget).
	dials0, bytes0 := dialer.dials.Load(), dialer.bytesRead.Load()

	type res struct {
		err  error
		fmtd string
	}
	ch := make(chan res, 1)
	go func() {
		f, e := drive(ctx, client, driveMode)
		ch <- res{e, f}
	}()

	r, ok, fz := fuzzutil.Wait(ch, callWallBound+2*time.Second)
	if !ok {
		t.Logf("stall monitor: process frozen %s of the wait window", fz)
		t.Fatalf("driver interaction did not return within bound (mode=%d opSel=%d lenMode=%d)", mode, opSel, lenMode)
	}
	runtime.ReadMemStats(&ms1)
	dials1, bytes1 := dialer.dials.Load(), dialer.bytesRead.Load()
	// oracle (b): the SCRAM password must never surface.
	if r.err != nil && containsCanary(r.err.Error()) {
		t.Fatalf("CANARY LEAK in error: %v", r.err)
	}
	if containsCanary(r.fmtd) {
		t.Fatalf("CANARY LEAK in value: %s", r.fmtd)
	}
	// oracle (a): allocation not attributable to connection churn must stay
	// under allocCeiling (see allocOverBudget). Churn itself is only scaled
	// for, never bounded: see the "does NOT verify" note on allocCeiling.
	dials, bytesRead := dials1-dials0, bytes1-bytes0
	d := ms1.TotalAlloc - ms0.TotalAlloc
	if over, bound := allocOverBudget(d, dials, bytesRead); over {
		t.Fatalf("alloc delta %d exceeds bound %d (%d dials x %d + %d bytes read x %d + %d ceiling) for %d body bytes",
			d, bound, dials, perDialAlloc, bytesRead, perByteAlloc, allocCeiling, len(body))
	}
	// oracle (e): the monitor must back off. A server-monitor heartbeat flood is the one thing
	// oracle (a) cannot see, it only scales its budget by dials. The known moreToCome trigger
	// is exempt (see knownMoreToComeFlood); any other flood fails here.
	if msg := heartbeatFloodReport(monitoring, dialer.hbFailed.Load(), dials, mode, opSel, lenMode, body); msg != "" {
		t.Fatal(msg)
	}
}

// heartbeatFloodReport is oracle (e): "" when the interaction is fine (or is the known, exempt
// moreToCome flood), otherwise the failure message. A function of plain values so that
// TestHeartbeatFloodReport can show it both red and green without a driver in the loop.
func heartbeatFloodReport(monitoring string, hb, dials int64, mode, opSel, lenMode byte, body []byte) string {
	if hb <= maxHeartbeatsPerInteraction || knownMoreToComeFlood(monitoring, mode, opSel, lenMode, body) {
		return ""
	}
	return fmt.Sprintf("heartbeat flood: %d failed server-monitor heartbeats in one interaction (bound %d; %d dials; mode=%d opSel=%d lenMode=%d, %d body bytes) — the monitor is not backing off",
		hb, maxHeartbeatsPerInteraction, dials, mode, opSel, lenMode, len(body))
}

func FuzzMongoReply(f *testing.F) {
	// valid-ish exchanges
	validHello, _ := bson.Marshal(cannedHelloDoc())
	helloBody := append([]byte{0, 0, 0, 0, 0}, validHello...) // flagBits + kind0 + doc
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), helloBody)  // fuzz hello = valid hello
	f.Add(uint8(1), uint8(0), uint8(0), uint8(0), []byte{})   // canned hello then empty
	f.Add(uint8(1), uint8(0), uint8(0), uint8(1), helloBody)  // canned hello then a doc

	// error-document echo (class c)
	errDoc, _ := bson.Marshal(bson.D{{Key: "ok", Value: int32(0)}, {Key: "errmsg", Value: "auth failed: bad things"}, {Key: "code", Value: int32(18)}})
	f.Add(uint8(1), uint8(0), uint8(0), uint8(0), append([]byte{0, 0, 0, 0, 0}, errDoc...))

	// known-bad shapes
	f.Add(uint8(0), uint8(0), uint8(1), uint8(0), []byte{0, 0, 0, 0, 0})                // declared len >> sent
	f.Add(uint8(0), uint8(0), uint8(2), uint8(0), []byte{0, 0, 0, 0, 0})                // declared header-only
	f.Add(uint8(0), uint8(1), uint8(0), uint8(0), []byte{1, 2, 3, 4})                   // OP_REPLY opcode, garbage
	f.Add(uint8(0), uint8(9), uint8(0), uint8(0), []byte{1, 2, 3, 4})                   // garbage opcode
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), []byte{})                             // empty body
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), []byte{5, 0, 0, 0, 0})                // minimal empty BSON doc fragment
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), []byte{0, 0, 0, 0, 0, 0xff, 0, 0, 0}) // bad BSON length

	probe, budget, haveBudget := mongoResguardProbe(f, mongoBudgetReply)
	f.Fuzz(func(t *testing.T, mode, opSel, lenMode, driveMode uint8, body []byte) {
		if len(body) > maxWireLen {
			body = body[:maxWireLen]
		}
		// resguard meters alloc/CPU against a calibrated budget; the pre-existing
		// inline 32 MiB bound + canary/echo oracles inside runInteraction are kept.
		cost := probe.Measure(len(body), func() {
			runInteractionMode(t, fuzzMonitoringMode, mode, opSel, lenMode, driveMode, body)
		})
		resguard.FeedCoverage(cost)
		// The RESGUARD alloc/mallocs budget is calibrated on benign seeds and has no churn term,
		// so the known moreToCome flood (~48 MB/s by design of the bug) always breaches it, and
		// whether it does depends on host speed: the 2026-11-21/25/30 "transient" quarantines.
		// Oracle (a) already budgets that class per dial, so skip the flat budget for it only.
		if haveBudget && !knownMoreToComeFlood(fuzzMonitoringMode, mode, opSel, lenMode, body) {
			budget.Check(t.Fatalf, cost)
		}
	})
}
