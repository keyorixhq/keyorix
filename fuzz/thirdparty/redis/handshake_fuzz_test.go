package redishostile

// handshake_fuzz_test.go — FuzzRedisHandshake: the connection handshake of the go-redis
// client as Keyorix builds it (internal/dynamic/redis.go connectRedisTracked), driven
// against a loopback server whose reply to EVERY handshake step is fuzzer-chosen.
//
// FuzzRedisReply fuzzes the reply to one application command and answers the handshake
// with canned stubs. A hostile or intercepted target controls the handshake replies too,
// and Keyorix's first call on a new client is Ping, so this target covers:
//
//	HELLO 3 AUTH <pw>  ->  (AUTH <pw> if HELLO was rejected)  ->  CLIENT SETNAME
//	->  CLIENT MAINT_NOTIFICATIONS  ->  CLIENT SETINFO LIB-NAME / LIB-VER  ->  PING
//
// Client shape: redis.ParseURL on a DSN with a password (Protocol 3, identity NOT
// disabled, library defaults otherwise), run once without and once with
// netutil.RESPGuardDialer in front, exactly as connectRedisTracked layers them. Only
// the timeouts are shortened so an iteration stays fast.
//
// Oracles (sound direction only):
//   - no panic escapes the client (runBounded);
//   - every call returns within the wall bound (runBounded -> fuzzutil.WaitBounded);
//   - allocation stays within the resguard budget (testdata/resguard-redis-handshake.json);
//   - ping-error: if the only reply the server ever sent to PING was an error frame, the
//     caller sees a non-nil Err;
//   - auth-error: if the server answered AUTH with an error frame, the caller sees a
//     non-nil Err (a rejected credential is never reported as success);
//   - no-unauthenticated-pooled-conn: if the handshake failed (the server never saw a
//     PING) no connection stays in the client's pool.
//
// ping-error and auth-error are evaluated only when every reply before the one under
// test is exactly one RESP frame (plan.framed). A reply carrying extra or out-of-band
// frames (raw bytes, push frames) desynchronises the stream by the server's own
// protocol violation, which the client cannot be asked to survive; those inputs still
// run under the panic, wall-bound and allocation oracles.
//
// What these oracles do NOT verify: that a successful Ping means the server was honest;
// that every error reply is classified the same way across versions; allocation of the
// harness server itself; anything beyond HELLO..PING (Keyorix's later Do calls are
// FuzzRedisReply's job). Inputs that declare a RESP length above redisDeclaredAllowance
// are skipped, as in FuzzRedisReply.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/keyorixhq/keyorix/fuzz/thirdparty/internal/hostile"
	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/resguard"
	"github.com/keyorixhq/keyorix/internal/netutil"
)

const (
	redisBudgetHandshake    = "testdata/resguard-redis-handshake.json"
	handshakePassword       = "hs-fuzz-credential-canary-do-not-appear-in-error"
	handshakeWallBound      = 6 * time.Second
	handshakeCallContext    = 2 * time.Second
	handshakeIOTimeout      = 300 * time.Millisecond
	handshakeMaxPayloadSize = 255
)

// handshakeStep is one server reply slot, in the order go-redis sends them.
type handshakeStep int

const (
	stHello handshakeStep = iota
	stAuth
	stSetName
	stMaint
	stInfo1
	stInfo2
	stPing
	nSteps
)

var stepNames = [nSteps]string{"HELLO", "AUTH", "SETNAME", "MAINT", "SETINFO1", "SETINFO2", "PING"}

func (s handshakeStep) String() string { return stepNames[s] }

// stepReply is the byte string the server writes for one step plus what the oracles
// need to know about it.
type stepReply struct {
	b        []byte
	errFrame bool // the reply is exactly one RESP error frame (possibly after an attribute)
	oneFrame bool // the reply is exactly one logical frame by construction (no push, no raw bytes)
}

type handshakePlan struct {
	clientName bool
	replies    [nSteps]stepReply
}

// framed reports whether every step before `upto` is a single well-formed frame.
func (p handshakePlan) framed(upto handshakeStep) bool {
	for s := range upto {
		if !p.replies[s].oneFrame {
			return false
		}
	}
	return true
}

func okReply(s handshakeStep) []byte {
	switch s {
	case stHello:
		return helloMap
	case stPing:
		return []byte("+PONG\r\n")
	}
	return []byte("+OK\r\n")
}

func crlfClean(p []byte) []byte {
	out := bytes.ReplaceAll(p, []byte("\r"), []byte(" "))
	return bytes.ReplaceAll(out, []byte("\n"), []byte(" "))
}

func bulk(p []byte) []byte {
	return append([]byte("$"+strconv.Itoa(len(p))+"\r\n"), append(append([]byte(nil), p...), '\r', '\n')...)
}

// pushFrame is a three-element RESP3 push frame whose first element is name.
func pushFrame(name []byte) []byte {
	out := []byte(">3\r\n")
	out = append(out, bulk(name)...)
	out = append(out, bulk([]byte("ch"))...)
	return append(out, bulk([]byte("hi"))...)
}

// buildReply turns (kind, payload) into the reply for one step. The kinds are the RESP2
// and RESP3 building blocks; kind 15 is raw bytes.
func buildReply(s handshakeStep, kind byte, payload []byte) stepReply {
	r := stepReply{oneFrame: true}
	flag, rest := byte(0), []byte(nil)
	if len(payload) > 0 {
		flag, rest = payload[0], payload[1:]
	}
	switch kind % 16 {
	case 0:
		r.b = okReply(s)
	case 1:
		r.b = append(append([]byte("+"), crlfClean(payload)...), '\r', '\n')
	case 2:
		r.b = append(append([]byte("-"), crlfClean(payload)...), '\r', '\n')
		r.errFrame = true
	case 3:
		var buf [8]byte
		copy(buf[:], payload)
		r.b = []byte(":" + strconv.FormatInt(int64(binary.BigEndian.Uint64(buf[:])), 10) + "\r\n")
	case 4:
		r.b = bulk(payload)
	case 5:
		r.b = append(append([]byte("*3\r\n:7\r\n"), bulk(payload)...), []byte("*1\r\n+n\r\n")...)
	case 6:
		r.b = append(append([]byte("%1\r\n"), bulk(payload)...), []byte(":1\r\n")...)
	case 7:
		r.b = append([]byte("~2\r\n:1\r\n"), bulk(payload)...)
	case 8: // push frame alone
		r.b = pushFrame(rest)
		r.oneFrame = false
	case 9: // push frame ahead of the real reply (ok, or an error when flag&1)
		r.b = pushFrame(rest)
		if flag&1 == 1 {
			r.b = append(r.b, []byte("-ERR after push\r\n")...)
		} else {
			r.b = append(r.b, okReply(s)...)
		}
		r.oneFrame = false
	case 10: // attribute ahead of the real reply (ok, or an error when flag&1)
		r.b = append(append([]byte("|1\r\n+k\r\n"), bulk(rest)...), okReply(s)...)
		if flag&1 == 1 {
			r.b = append(append([]byte("|1\r\n+k\r\n"), bulk(rest)...), []byte("-ERR after attr\r\n")...)
			r.errFrame = true
		}
	case 11:
		r.b = append(append([]byte(","), crlfClean(payload)...), '\r', '\n')
	case 12:
		if flag&1 == 1 {
			r.b = []byte("#t\r\n")
		} else {
			r.b = []byte("#f\r\n")
		}
	case 13:
		if flag&1 == 1 {
			r.b = []byte("$-1\r\n")
		} else {
			r.b = []byte("_\r\n")
		}
	case 14:
		if flag&1 == 1 {
			v := append([]byte("txt:"), payload...)
			r.b = append([]byte("="+strconv.Itoa(len(v))+"\r\n"), append(v, '\r', '\n')...)
		} else {
			r.b = append(append([]byte("("), crlfClean(payload)...), '\r', '\n')
		}
	default: // 15: raw bytes
		r.b = append([]byte(nil), payload...)
		r.oneFrame = false
	}
	return r
}

// decodeHandshake maps fuzzer bytes to a plan: one flag byte (bit 0: client_name in the
// DSN, which adds CLIENT SETNAME), then per step a kind byte, a length byte and that
// many payload bytes. Missing bytes mean "kind 0, the canonical success reply".
func decodeHandshake(data []byte) handshakePlan {
	var p handshakePlan
	if len(data) > 0 {
		p.clientName = data[0]&1 == 1
		data = data[1:]
	}
	for s := range nSteps {
		var kind byte
		var payload []byte
		if len(data) >= 2 {
			kind = data[0]
			n := min(int(data[1]), len(data)-2)
			payload = data[2 : 2+n]
			data = data[2+n:]
		}
		p.replies[s] = buildReply(s, kind, payload)
	}
	return p
}

// stepSpec / encodePlan build fuzzer bytes for seeds and tests.
type stepSpec struct {
	step    handshakeStep
	kind    byte
	payload string
}

func encodePlan(flags byte, specs ...stepSpec) []byte {
	out := []byte{flags}
	for s := range nSteps {
		var sp *stepSpec
		for i := range specs {
			if specs[i].step == s {
				sp = &specs[i]
			}
		}
		if sp == nil {
			out = append(out, 0, 0)
			continue
		}
		out = append(out, sp.kind, byte(len(sp.payload)))
		out = append(out, sp.payload...)
	}
	return out
}

// stepStats counts replies the server wrote per step (non-vacuity).
type stepStats struct{ n [nSteps]atomic.Int64 }

func (st *stepStats) String() string {
	var sb strings.Builder
	for s := range nSteps {
		fmt.Fprintf(&sb, "%s=%d ", s, st.n[s].Load())
	}
	return strings.TrimSpace(sb.String())
}

// missing lists the steps never reached.
func (st *stepStats) missing(want ...handshakeStep) []string {
	var m []string
	for _, s := range want {
		if st.n[s].Load() == 0 {
			m = append(m, s.String())
		}
	}
	return m
}

// serverObs is what the loopback server saw, for the oracles.
type serverObs struct {
	errSent [nSteps]atomic.Int64
	sent    [nSteps]atomic.Int64
}

// readArgs parses one RESP command (array of bulk strings) into its arguments.
func readArgs(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if len(line) == 0 || line[0] != '*' {
		return nil, nil
	}
	n, _ := strconv.Atoi(trimCRLF(line[1:]))
	if n < 0 || n > 16 {
		return nil, nil
	}
	args := make([]string, 0, n)
	for range n {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if len(hdr) == 0 || hdr[0] != '$' {
			return nil, nil
		}
		blen, _ := strconv.Atoi(trimCRLF(hdr[1:]))
		if blen < 0 || blen > 1<<16 {
			return nil, nil
		}
		buf := make([]byte, blen+2)
		if _, err := readFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:blen]))
	}
	return args, nil
}

// serveHandshake answers each handshake command with the plan's reply for that step.
// Every connection starts the script afresh (the client may redial).
func serveHandshake(c net.Conn, plan handshakePlan, obs *serverObs, stats *stepStats) {
	r := bufio.NewReader(c)
	infoN := 0
	for {
		args, err := readArgs(r)
		if err != nil || len(args) == 0 {
			return
		}
		step := handshakeStep(-1)
		switch upper(args[0]) {
		case "HELLO":
			step = stHello
		case "AUTH":
			step = stAuth
		case "PING":
			step = stPing
		case "CLIENT":
			if len(args) < 2 {
				break
			}
			switch upper(args[1]) {
			case "SETNAME":
				step = stSetName
			case "MAINT_NOTIFICATIONS":
				step = stMaint
			case "SETINFO":
				infoN++
				step = stInfo1
				if infoN > 1 {
					step = stInfo2
				}
			}
		}
		if step < 0 {
			_, _ = c.Write([]byte("-ERR unknown command\r\n"))
			continue
		}
		rep := plan.replies[step]
		// Record before writing: once the reply is on the wire the client can return and
		// the oracles read obs, so counting after the write lets them see a reply that was
		// sent as never sent (TestServeHandshakeRecordsBeforeReply).
		obs.sent[step].Add(1)
		if rep.errFrame {
			obs.errSent[step].Add(1)
		}
		if stats != nil {
			stats.n[step].Add(1)
		}
		if len(rep.b) > 0 {
			_, _ = c.Write(rep.b)
		}
	}
}

// newHandshakeClient builds the client the way connectRedisTracked does: ParseURL
// defaults, the redis dialer, and optionally RESPGuardDialer outermost.
func newHandshakeClient(addr string, clientName, guarded bool) (*redis.Client, error) {
	dsn := "redis://:" + handshakePassword + "@" + addr + "/0"
	if clientName {
		dsn += "?client_name=kx-hs"
	}
	opts, err := redis.ParseURL(dsn)
	if err != nil {
		return nil, err
	}
	opts.DialTimeout = handshakeCallContext
	opts.ReadTimeout = handshakeIOTimeout
	opts.WriteTimeout = handshakeIOTimeout
	opts.Dialer = redis.NewDialer(opts)
	if guarded {
		opts.Dialer = netutil.RESPGuardDialer(opts.Dialer, netutil.RESPLimits{})
	}
	return redis.NewClient(opts), nil
}

// oracleTB is the subset of testing.TB the oracles report through, so a red proof can
// run the same oracles against a deliberately broken subject and read the verdict.
type oracleTB interface {
	Helper()
	Errorf(format string, args ...any)
	Logf(format string, args ...any)
}

// runBounded runs fn under the panic and wall-bound oracles. It reports whether fn
// returned (the caller must not read fn's results otherwise).
func runBounded(tb oracleTB, wall time.Duration, fn func(ctx context.Context)) bool {
	tb.Helper()
	done := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), handshakeCallContext)
	defer cancel()
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				tb.Errorf("ORACLE panic escaped driver error path: %v", r)
			}
		}()
		fn(ctx)
	}()
	fuzzutil.WaitBounded(tb, done, wall, fmt.Sprintf("ORACLE bounded-time: driver call did not return within %s of a hostile reply", wall))
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// handshakeSubject is the call under test; the default is Keyorix's Ping. Red proofs
// substitute a broken one.
type handshakeSubject func(ctx context.Context, c *redis.Client) error

func pingSubject(ctx context.Context, c *redis.Client) error { return c.Ping(ctx).Err() }

func poolTotal(c *redis.Client) int { return int(c.PoolStats().TotalConns) }

// driveHandshake runs one plan against a fresh server and client and applies the oracles.
func driveHandshake(t *testing.T, otb oracleTB, plan handshakePlan, guarded bool, subject handshakeSubject, pool func(*redis.Client) int, stats *stepStats) {
	t.Helper()
	obs := &serverObs{}
	srv := hostile.NewServer(t, func(c net.Conn) { serveHandshake(c, plan, obs, stats) })
	defer srv.Close()
	client, err := newHandshakeClient(srv.Addr(), plan.clientName, guarded)
	if err != nil {
		t.Fatalf("harness: build client: %v", err)
	}
	defer func() { _ = client.Close() }()

	var callErr error
	if !runBounded(otb, handshakeWallBound, func(ctx context.Context) { callErr = subject(ctx, client) }) {
		return
	}
	mode := "plain"
	if guarded {
		mode = "guarded"
	}
	// A secret the caller configured must not come back in the error text.
	if callErr != nil && strings.Contains(callErr.Error(), handshakePassword) {
		otb.Errorf("ORACLE credential-in-error (%s): client error contains the configured password: %q", mode, callErr.Error())
	}
	// ping-error: the only PING reply ever sent was an error frame.
	if obs.errSent[stPing].Load() > 0 && obs.errSent[stPing].Load() == obs.sent[stPing].Load() && plan.framed(stPing) && callErr == nil {
		otb.Errorf("ORACLE ping-error (%s): server answered PING with an error frame but the caller saw success", mode)
	}
	// auth-error: the server rejected AUTH.
	if obs.errSent[stAuth].Load() > 0 && plan.framed(stAuth) && callErr == nil {
		otb.Errorf("ORACLE auth-error (%s): server answered AUTH with an error frame but the caller saw success", mode)
	}
	// no unauthenticated pooled connection after a failed handshake.
	if callErr != nil && obs.sent[stPing].Load() == 0 {
		if n := pool(client); n != 0 {
			otb.Errorf("ORACLE pooled-conn (%s): handshake failed (%v) but %d connection(s) stay in the pool", mode, callErr, n)
		}
	}
}

// driveHandshakeInput runs one fuzzer input without and with the RESP guard.
func driveHandshakeInput(t *testing.T, data []byte) {
	plan := decodeHandshake(data)
	for _, guarded := range []bool{false, true} {
		driveHandshake(t, t, plan, guarded, pingSubject, poolTotal, nil)
	}
}

func handshakeDeclaredLenExceeds(p handshakePlan) bool {
	for s := range nSteps {
		if redisDeclaredLenExceeds(p.replies[s].b) {
			return true
		}
	}
	return false
}

func handshakeSeeds() [][]byte {
	pushOK := string([]byte{0}) + "invalidate"  // push frame, then the ok reply
	pushErr := string([]byte{1}) + "invalidate" // push frame, then an error reply
	attrErr := string([]byte{1}) + "x"          // attribute, then an error reply
	attrOK := string([]byte{0}) + "x"           // attribute, then the ok reply
	helloErr := stepSpec{stHello, 2, "ERR unknown command 'HELLO'"}
	return [][]byte{
		encodePlan(0),
		encodePlan(1),
		encodePlan(0, helloErr),
		encodePlan(0, helloErr, stepSpec{stAuth, 2, "WRONGPASS invalid username-password pair"}),
		encodePlan(0, stepSpec{stAuth, 2, "ERR auth failed"}),
		encodePlan(0, helloErr, stepSpec{stAuth, 10, attrErr}),
		encodePlan(0, stepSpec{stPing, 2, "LOADING data set"}),
		encodePlan(0, stepSpec{stPing, 2, "NOAUTH Authentication required"}),
		encodePlan(0, stepSpec{stPing, 10, attrErr}),
		encodePlan(0, stepSpec{stPing, 10, attrOK}),
		encodePlan(0, stepSpec{stPing, 1, "PONG"}),
		encodePlan(0, stepSpec{stPing, 4, "hello"}),
		encodePlan(0, stepSpec{stPing, 3, "\x00\x00\x00\x00\x00\x00\x00\x01"}),
		encodePlan(0, stepSpec{stPing, 5, "x"}),
		encodePlan(0, stepSpec{stPing, 6, "k"}),
		encodePlan(0, stepSpec{stPing, 7, "k"}),
		encodePlan(0, stepSpec{stPing, 11, "3.14"}),
		encodePlan(0, stepSpec{stPing, 12, "\x01"}),
		encodePlan(0, stepSpec{stPing, 13, "\x00"}),
		encodePlan(0, stepSpec{stPing, 14, "\x00123456789"}),
		encodePlan(0, stepSpec{stPing, 14, "\x01hi"}),
		encodePlan(0, stepSpec{stPing, 15, ""}),
		encodePlan(0, stepSpec{stPing, 15, "+PO"}),
		encodePlan(0, stepSpec{stPing, 9, pushOK}),
		encodePlan(0, stepSpec{stPing, 9, pushErr}),
		encodePlan(0, stepSpec{stPing, 8, pushOK}),
		encodePlan(0, stepSpec{stAuth, 9, pushErr}, helloErr),
		encodePlan(0, stepSpec{stHello, 4, "not-a-map"}),
		encodePlan(0, stepSpec{stHello, 1, "OK"}),
		encodePlan(0, stepSpec{stHello, 6, "proto"}),
		encodePlan(0, stepSpec{stHello, 10, attrOK}),
		encodePlan(0, stepSpec{stHello, 9, pushOK}),
		encodePlan(0, stepSpec{stHello, 13, "\x00"}),
		encodePlan(0, stepSpec{stHello, 15, "%1\r\n+proto\r\n:2\r\n"}),
		encodePlan(0, stepSpec{stMaint, 2, "ERR unknown subcommand"}),
		encodePlan(0, stepSpec{stMaint, 4, "x"}),
		encodePlan(0, stepSpec{stMaint, 8, pushOK}),
		encodePlan(0, stepSpec{stInfo1, 2, "ERR Unknown subcommand"}, stepSpec{stInfo2, 2, "ERR Unknown subcommand"}),
		encodePlan(0, stepSpec{stInfo1, 4, "x"}, stepSpec{stInfo2, 13, "\x00"}),
		encodePlan(0, stepSpec{stInfo2, 15, "garbage"}),
		encodePlan(1, stepSpec{stSetName, 2, "ERR invalid name"}),
		encodePlan(1, stepSpec{stSetName, 4, "x"}),
		encodePlan(1, stepSpec{stHello, 2, "ERR unknown command"}, stepSpec{stSetName, 2, "ERR no"}),
	}
}

func FuzzRedisHandshake(f *testing.F) {
	for _, s := range handshakeSeeds() {
		f.Add(s)
	}
	probe, budget, haveBudget := redisResguardProbe(f, redisBudgetHandshake)
	f.Fuzz(func(t *testing.T, data []byte) {
		if handshakeDeclaredLenExceeds(decodeHandshake(data)) {
			t.Skip("declared length above redisDeclaredAllowance: see redisDeclaredAllowance")
		}
		measureRedis(t, probe, budget, haveBudget, data, driveHandshakeInput)
	})
}

// --- calibration / budget ------------------------------------------------------------

func handshakeBenign() [][]byte {
	return [][]byte{
		encodePlan(0),
		encodePlan(1),
		encodePlan(0, stepSpec{stHello, 2, "ERR unknown command 'HELLO'"}),
		encodePlan(0, stepSpec{stPing, 2, "LOADING data set"}),
		encodePlan(0, stepSpec{stMaint, 2, "ERR unknown subcommand"}),
		encodePlan(0, stepSpec{stPing, 4, "hello"}),
	}
}

func calibrateHandshake(t testing.TB) resguard.Budget {
	t.Helper()
	probe := resguard.New(t, resguard.Options{SampleEvery: 1})
	tt := t.(*testing.T)
	var costs []resguard.Cost
	for range 3 {
		for _, seed := range handshakeBenign() {
			costs = append(costs, probe.Measure(len(seed), func() { driveHandshakeInput(tt, seed) }))
		}
	}
	b := resguard.Calibrate("redis_handshake", costs, resguard.DefaultFactor)
	b.KeepOnly(redisMemMeters...)
	return b
}

func TestResguardRedisHandshakeCalibrate(t *testing.T) {
	b := calibrateHandshake(t)
	if len(b.Meters) == 0 {
		t.Fatalf("no memory meter calibrated; %s", b.Summary())
	}
	if os.Getenv("RESGUARD_CALIBRATE") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := b.WriteJSON(redisBudgetHandshake); err != nil {
			t.Fatalf("write budget: %v", err)
		}
		t.Logf("wrote %s: %s", redisBudgetHandshake, b.Summary())
	}
}

// TestResguardRedisHandshakeRedGreen: the committed budget passes a benign plan and
// trips on a 1000x allocation amplification of it.
func TestResguardRedisHandshakeRedGreen(t *testing.T) {
	b, err := resguard.LoadBudget(redisBudgetHandshake)
	if err != nil {
		t.Fatalf("load committed budget %s: %v", redisBudgetHandshake, err)
	}
	if _, ok := b.Meters["alloc_bytes"]; !ok {
		t.Fatalf("no alloc_bytes budget in %s; %s", redisBudgetHandshake, b.Summary())
	}
	probe := resguard.New(t, resguard.Options{SampleEvery: 1})
	seed := encodePlan(0)
	green := probe.Measure(len(seed), func() { driveHandshakeInput(t, seed) })
	if b.Check(func(string, ...any) {}, green) {
		t.Fatalf("GREEN: benign handshake (alloc=%d) must pass the budget", green.AllocBytes)
	}
	red := green
	red.Sampled = true
	red.AllocBytes = green.AllocBytes*1000 + 1<<30
	red.Mallocs = green.Mallocs*1000 + 1
	var msg string
	if !b.Check(func(f string, a ...any) { msg = fmt.Sprintf(f, a...) }, red) {
		t.Fatalf("RED: a 1000x alloc amplification must trip the budget")
	}
	if !strings.Contains(msg, "alloc_bytes") {
		t.Fatalf("RED: failure message should name alloc_bytes: %q", msg)
	}
	// A real over-allocation, not a faked Cost: a subject that holds 256 MiB while the
	// probe measures must exceed the budget too.
	var sink [][]byte
	real := probe.Measure(len(seed), func() {
		driveHandshakeInput(t, seed)
		for range 256 {
			sink = append(sink, make([]byte, 1<<20))
		}
	})
	_ = sink
	if !b.Check(func(string, ...any) {}, real) {
		t.Fatalf("RED: a subject that allocates 256 MiB (alloc=%d) must trip the budget", real.AllocBytes)
	}
	t.Logf("GREEN alloc=%d passes; RED(real) alloc=%d fires; RED(x1000) fires: %s", green.AllocBytes, real.AllocBytes, msg)
}

// --- behaviour tests -----------------------------------------------------------------

func TestRedisHandshakeCanonical(t *testing.T) {
	for _, guarded := range []bool{false, true} {
		var st stepStats
		rec := &recorder{}
		driveHandshake(t, rec, decodeHandshake(encodePlan(0)), guarded, pingSubject, poolTotal, &st)
		if len(rec.msgs) != 0 {
			t.Fatalf("guarded=%v: canonical handshake violated an oracle: %v", guarded, rec.msgs)
		}
		if m := st.missing(stHello, stPing); len(m) != 0 {
			t.Fatalf("guarded=%v: canonical handshake did not reach %v (%s)", guarded, m, &st)
		}
	}
}

// recorder is an oracleTB that records violations instead of failing the test.
type recorder struct{ msgs []string }

func (r *recorder) Helper() {}
func (r *recorder) Errorf(f string, a ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(f, a...))
}
func (r *recorder) Logf(string, ...any) {}

func (r *recorder) has(sub string) bool {
	for _, m := range r.msgs {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

// reachedSteps are the steps non-vacuity requires: every step Keyorix's client sends.
// SETNAME needs client_name in the DSN, which seeds set.
var reachedSteps = []handshakeStep{stHello, stAuth, stSetName, stMaint, stInfo1, stInfo2, stPing}

// randomPlanInput builds a pseudo-random fuzzer input (deterministic from seed) shaped
// like what the mutator produces: a mix of valid kinds and truncations.
func randomPlanInput(rng *rand.Rand) []byte {
	out := []byte{byte(rng.Intn(2))}
	for range nSteps {
		if rng.Intn(3) == 0 { // keep canonical most of the time so later steps stay reachable
			out = append(out, byte(rng.Intn(16)))
		} else {
			out = append(out, 0)
		}
		n := rng.Intn(12)
		out = append(out, byte(n))
		for range n {
			out = append(out, byte(rng.Intn(256)))
		}
	}
	return out
}

// TestRedisHandshakeStepsReached is the non-vacuity check: over the seeds plus 150
// deterministic pseudo-random inputs, every handshake step must have been answered at
// least once, and the counts are logged so a drop is visible.
func TestRedisHandshakeStepsReached(t *testing.T) {
	var st stepStats
	run := func(data []byte) {
		plan := decodeHandshake(data)
		if handshakeDeclaredLenExceeds(plan) {
			return
		}
		for _, guarded := range []bool{false, true} {
			rec := &recorder{}
			driveHandshake(t, rec, plan, guarded, pingSubject, poolTotal, &st)
			if len(rec.msgs) != 0 {
				t.Errorf("oracle violation on input %x (guarded=%v): %v", data, guarded, rec.msgs)
			}
		}
	}
	for _, s := range handshakeSeeds() {
		run(s)
	}
	seedCounts := st.String()
	rng := rand.New(rand.NewSource(1))
	for range 150 {
		run(randomPlanInput(rng))
	}
	t.Logf("replies consumed per step, seeds only:        %s", seedCounts)
	t.Logf("replies consumed per step, seeds + 150 mixed: %s", &st)
	if m := st.missing(reachedSteps...); len(m) != 0 {
		t.Fatalf("NON-VACUITY: handshake steps never reached: %v (%s)", m, &st)
	}
}

// TestRedisHandshakeNonVacuityRed: the non-vacuity check must notice a target that
// never gets past HELLO.
func TestRedisHandshakeNonVacuityRed(t *testing.T) {
	var st stepStats
	for range 5 {
		driveHandshake(t, &recorder{}, decodeHandshake(encodePlan(0, stepSpec{stHello, 4, "not-a-map"})), false, pingSubject, poolTotal, &st)
	}
	m := st.missing(reachedSteps...)
	if len(m) == 0 || st.n[stHello].Load() == 0 {
		t.Fatalf("RED: a HELLO-only target must report missing steps; got missing=%v (%s)", m, &st)
	}
	for _, want := range []string{"PING", "SETINFO1", "MAINT"} {
		if !strings.Contains(strings.Join(m, ","), want) {
			t.Fatalf("RED: %s must be reported missing; got %v", want, m)
		}
	}
}

// TestRedisHandshakeOraclesRed runs the oracles against deliberately broken subjects.
func TestRedisHandshakeOraclesRed(t *testing.T) {
	pingErr := decodeHandshake(encodePlan(0, stepSpec{stPing, 2, "ERR boom"}))
	authErr := decodeHandshake(encodePlan(0, stepSpec{stHello, 2, "ERR unknown command"}, stepSpec{stAuth, 2, "WRONGPASS no"}))
	failedHello := decodeHandshake(encodePlan(0, stepSpec{stHello, 4, "not-a-map"}))

	t.Run("ping-error green: real client reports the error", func(t *testing.T) {
		rec := &recorder{}
		driveHandshake(t, rec, pingErr, false, pingSubject, poolTotal, nil)
		if len(rec.msgs) != 0 {
			t.Fatalf("GREEN: %v", rec.msgs)
		}
	})
	t.Run("ping-error red: subject swallows the error", func(t *testing.T) {
		rec := &recorder{}
		swallow := func(ctx context.Context, c *redis.Client) error { _ = c.Ping(ctx).Err(); return nil }
		driveHandshake(t, rec, pingErr, false, swallow, poolTotal, nil)
		if !rec.has("ORACLE ping-error") {
			t.Fatalf("RED: ping-error oracle did not fire: %v", rec.msgs)
		}
	})
	t.Run("auth-error green and red", func(t *testing.T) {
		rec := &recorder{}
		driveHandshake(t, rec, authErr, false, pingSubject, poolTotal, nil)
		if len(rec.msgs) != 0 {
			t.Fatalf("GREEN: %v", rec.msgs)
		}
		swallow := func(ctx context.Context, c *redis.Client) error { _ = c.Ping(ctx).Err(); return nil }
		driveHandshake(t, rec, authErr, true, swallow, poolTotal, nil)
		if !rec.has("ORACLE auth-error") {
			t.Fatalf("RED: auth-error oracle did not fire: %v", rec.msgs)
		}
	})
	t.Run("pooled-conn green and red", func(t *testing.T) {
		rec := &recorder{}
		driveHandshake(t, rec, failedHello, false, pingSubject, poolTotal, nil)
		if len(rec.msgs) != 0 {
			t.Fatalf("GREEN: failed handshake left the pool non-empty or violated an oracle: %v", rec.msgs)
		}
		// Observation-level red: the pool probe reports a leftover connection.
		leaky := func(*redis.Client) int { return 1 }
		driveHandshake(t, rec, failedHello, false, pingSubject, leaky, nil)
		if !rec.has("ORACLE pooled-conn") {
			t.Fatalf("RED: pooled-conn oracle did not fire: %v", rec.msgs)
		}
	})
	t.Run("panic red", func(t *testing.T) {
		rec := &recorder{}
		boom := func(context.Context, *redis.Client) error { panic("injected") }
		driveHandshake(t, rec, decodeHandshake(encodePlan(0)), false, boom, poolTotal, nil)
		if !rec.has("ORACLE panic") {
			t.Fatalf("RED: panic oracle did not fire: %v", rec.msgs)
		}
	})
	t.Run("wall-bound red", func(t *testing.T) {
		rec := &recorder{}
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		ok := runBounded(rec, 300*time.Millisecond, func(context.Context) { <-release })
		if ok || !rec.has("ORACLE bounded-time") {
			t.Fatalf("RED: wall-bound oracle did not fire (returned=%v): %v", ok, rec.msgs)
		}
	})
	t.Run("credential-in-error red", func(t *testing.T) {
		rec := &recorder{}
		leak := func(ctx context.Context, c *redis.Client) error {
			_ = c.Ping(ctx).Err()
			return fmt.Errorf("auth with %s failed", handshakePassword)
		}
		driveHandshake(t, rec, decodeHandshake(encodePlan(0)), false, leak, poolTotal, nil)
		if !rec.has("ORACLE credential-in-error") {
			t.Fatalf("RED: credential-in-error oracle did not fire: %v", rec.msgs)
		}
	})
}

func TestRedisHandshakeDecode(t *testing.T) {
	p := decodeHandshake(nil)
	for s := range nSteps {
		if !bytes.Equal(p.replies[s].b, okReply(s)) {
			t.Errorf("step %s: empty input must decode to the canonical reply, got %q", s, p.replies[s].b)
		}
	}
	if !p.framed(nSteps) {
		t.Error("canonical plan must be framed")
	}
	for kind := range byte(16) {
		for _, payload := range []string{"", "x", "\x01xy", "\r\n\r\n"} {
			r := buildReply(stPing, kind, []byte(payload))
			if len(r.b) == 0 && kind != 15 {
				t.Errorf("kind %d payload %q built an empty reply", kind, payload)
			}
		}
	}
	// Out-of-band frames and raw bytes are never "framed", so the error oracles skip them.
	for _, kind := range []byte{8, 9, 15} {
		if decodeHandshake(encodePlan(0, stepSpec{stHello, kind, "x"})).framed(stAuth) {
			t.Errorf("kind %d must not count as a single frame", kind)
		}
	}
}
