package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- seeded, reproducible request sequence and test data; no secret is derived from it
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The request mix, in parts per thousand: reads far more often than writes,
// plus logins, token use, version listing, rotation, denied requests and
// audit reads. Writes go to per-lane queues so the ledger's order per secret
// is the order the server saw.
type opKind struct {
	name   string
	weight int
	write  bool
	expect []int // statuses counted as the expected outcome (2xx when empty)
}

var mix = []opKind{
	{name: "read", weight: 664},
	{name: "list", weight: 60},
	{name: "versions", weight: 50},
	{name: "update", weight: 80, write: true},
	{name: "rotate", weight: 20, write: true},
	{name: "create", weight: 15, write: true},
	{name: "delete", weight: 5, write: true},
	{name: "audit_read", weight: 40},
	{name: "login", weight: 2},
	{name: "denied_role", weight: 62, expect: []int{http.StatusForbidden}},
	{name: "denied_token", weight: 2, expect: []int{http.StatusUnauthorized, http.StatusTooManyRequests}},
}

// laneCount sizes the write lanes. A lane writes one request at a time, so
// with a fixed count a server that answers writes slower than the lane's share
// of the write rate fills the lane's queue and writes are dropped as
// "saturated": the mix is then not the one offered. One write per second per
// lane tolerates a write latency up to about a second. Each lane owns its own
// pool secrets, so there are never more lanes than pool secrets.
func laneCount(rate float64, pool int) int {
	w, total := 0, 0
	for _, k := range mix {
		total += k.weight
		if k.write {
			w += k.weight
		}
	}
	n := max(4, int(math.Ceil(rate*float64(w)/float64(total))))
	return max(1, min(n, pool))
}

type target struct {
	name        string
	st          *state
	rate        float64
	newConnPct  float64
	keep, fresh *http.Client
	out         string
	rng         *rand.Rand // scheduler goroutine only
	lanes       []*lane
	stats       *minuteStats
	wire        *wire
	ledger      *lineLog
	events      *lineLog
	inflight    chan struct{}
	stopped     atomic.Bool
	adminMu     sync.Mutex
	adminTok    string
	runTag      string
}

type lane struct {
	t       *target
	id      int
	rng     *rand.Rand
	q       chan string // op name
	pool    []poolSecret
	created []int64
	seq     int
}

func runLoad(args []string) error {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	var specs multiFlag
	fs.Var(&specs, "target", "NAME=STATE_FILE@RATE (requests per second); repeat for each server")
	out := fs.String("out", "", "output directory (ledger, per-minute stats, events)")
	seed := fs.Uint64("seed", 1, "seed of the request sequence")
	duration := fs.Duration("duration", 0, "stop after this long (0 = until SIGTERM/SIGINT)")
	newConn := fs.Float64("new-conn-pct", 5, "share of requests sent on a new connection with a full TLS handshake")
	downAfter := fs.Duration("down-after", 10*time.Minute, "stop a target whose /health failed this long while the others answered")
	timeout := fs.Duration("timeout", 30*time.Second, "per-request timeout")
	_ = fs.Parse(args)
	if len(specs) == 0 || *out == "" {
		return errors.New("-target and -out are required")
	}
	runTag := strconv.FormatInt(time.Now().Unix(), 36)
	var targets []*target
	for _, s := range specs {
		t, err := newTarget(s, *out, *seed, *newConn, *timeout, runTag)
		if err != nil {
			return err
		}
		targets = append(targets, t)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if *duration > 0 {
		// A cancel, not a deadline: the end stops new requests; api.do lets
		// those in flight finish, so none is miscounted as a timeout.
		var stop context.CancelFunc
		ctx, stop = context.WithCancel(ctx)
		defer time.AfterFunc(*duration, stop).Stop()
		defer stop()
	}
	var wg sync.WaitGroup
	for _, t := range targets {
		for _, l := range t.lanes {
			wg.Go(func() { l.run(ctx) })
		}
		wg.Go(func() { t.schedule(ctx) })
		wg.Go(func() { t.auditMonitor(ctx) })
		wg.Go(func() { t.stats.flushLoop(ctx, t) })
	}
	wg.Go(func() { healthProbe(ctx, targets, *out, *downAfter) })
	logf("load: %d target(s), seed %d, new connections %.1f%%, output %s", len(targets), *seed, *newConn, *out)
	<-ctx.Done()
	logf("load: stopping, waiting for in-flight requests")
	wg.Wait()
	for _, t := range targets {
		for range cap(t.inflight) { // every slot taken = no request in flight
			<-t.inflight
		}
		t.stats.flush(t, time.Now())
		t.ledger.close()
		t.events.close()
	}
	logf("load: done")
	return nil
}

func newTarget(spec, out string, seed uint64, newConn float64, timeout time.Duration, runTag string) (*target, error) {
	name, rest, ok1 := strings.Cut(spec, "=")
	path, rateS, ok2 := strings.Cut(rest, "@")
	rate, err := strconv.ParseFloat(rateS, 64)
	if !ok1 || !ok2 || err != nil || rate <= 0 {
		return nil, fmt.Errorf("-target %q: want NAME=STATE_FILE@RATE", spec)
	}
	st, err := readState(path)
	if err != nil {
		return nil, err
	}
	w := &wire{}
	keep, fresh, err := clients(st.CAFile, st.TLSName, timeout, w)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(out, name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(name))
	s := seed ^ h.Sum64()
	t := &target{
		name: name, st: st, rate: rate, newConnPct: newConn, keep: keep, fresh: fresh, out: dir, runTag: runTag,
		rng:      rand.New(rand.NewPCG(s, 0)), // #nosec G404 -- a reproducible request sequence, not a secret
		stats:    newMinuteStats(),
		wire:     w,
		inflight: make(chan struct{}, max(16, int(rate*4))),
	}
	for range cap(t.inflight) {
		t.inflight <- struct{}{}
	}
	if t.ledger, err = openLineLog(filepath.Join(dir, "ledger.tsv"), 0); err != nil {
		return nil, err
	}
	if t.events, err = openLineLog(filepath.Join(dir, "events.tsv"), 200); err != nil {
		return nil, err
	}
	lanes := laneCount(rate, len(st.Pool))
	for i := range lanes {
		l := &lane{t: t, id: i, q: make(chan string, 256),
			rng: rand.New(rand.NewPCG(s, uint64(i)+1))} // #nosec G404 -- reproducible values, test data only
		for j, p := range st.Pool {
			if j%lanes == i {
				l.pool = append(l.pool, p)
			}
		}
		t.lanes = append(t.lanes, l)
	}
	return t, nil
}

// schedule issues requests at a fixed rate (open loop): a slow server does not
// slow the offered load. When every in-flight slot is taken the request is not
// sent and is counted as "saturated" (a client-side limit, never a server error).
func (t *target) schedule(ctx context.Context) {
	total := 0
	for _, k := range mix {
		total += k.weight
	}
	interval := time.Duration(float64(time.Second) / t.rate)
	next := time.Now()
	for {
		next = next.Add(interval)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		if t.stopped.Load() {
			return
		}
		w := t.rng.IntN(total)
		var k opKind
		for _, k = range mix {
			if w < k.weight {
				break
			}
			w -= k.weight
		}
		fresh := t.rng.Float64()*100 < t.newConnPct
		tok := t.st.MachineTokens[t.rng.IntN(len(t.st.MachineTokens))]
		sec := t.st.Pool[t.rng.IntN(len(t.st.Pool))].ID
		if k.write {
			l := t.lanes[t.rng.IntN(len(t.lanes))]
			select {
			case l.q <- k.name:
			default:
				t.stats.add(k.name, "saturated", 0)
			}
			continue
		}
		select {
		case <-t.inflight:
		default:
			t.stats.add(k.name, "saturated", 0)
			continue
		}
		go func() {
			defer func() { t.inflight <- struct{}{} }()
			t.readOp(ctx, k, tok, sec, fresh)
		}()
	}
}

func (t *target) client(fresh bool) *api {
	c := t.keep
	if fresh {
		c = t.fresh
	}
	return &api{base: t.st.BaseURL, client: c}
}

func (t *target) readOp(ctx context.Context, k opKind, tok string, sec int64, fresh bool) {
	a := t.client(fresh)
	var path, method = "", "GET"
	switch k.name {
	case "read":
		path = fmt.Sprintf("/api/v1/secrets/%d?include_value=true", sec)
	case "list":
		path = fmt.Sprintf("/api/v1/secrets?project_id=%d&page_size=20", t.st.ProjectID)
	case "versions":
		path = fmt.Sprintf("/api/v1/secrets/%d/versions", sec)
	case "denied_role":
		path = "/api/v1/users"
	case "denied_token":
		path, tok = fmt.Sprintf("/api/v1/secrets/%d", sec), "kx_soak_invalid_"+strconv.FormatUint(t.rng.Uint64(), 16)
	case "audit_read":
		path, tok = "/api/v1/audit/logs?limit=50", t.admin(ctx, false)
	case "login":
		t.loginOp(ctx, a)
		return
	}
	start := time.Now()
	code, _, err := a.do(ctx, method, path, tok, nil)
	if k.name == "audit_read" && code == http.StatusUnauthorized {
		t.admin(ctx, true) // session expired: the next audit read logs in again
	}
	t.record(k, start, code, err)
}

// loginOp is a full interactive session: password login, then logout.
func (t *target) loginOp(ctx context.Context, a *api) {
	k := opKind{name: "login"}
	start := time.Now()
	code, b, err := a.do(ctx, "POST", "/auth/login", "", map[string]string{"username": t.st.AdminUser, "password": t.st.AdminPassword})
	if err == nil && code/100 == 2 {
		var env struct {
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		_ = json.Unmarshal(b, &env)
		code, _, err = a.do(ctx, "POST", "/auth/logout", env.Data.Token, nil)
	}
	t.record(k, start, code, err)
}

// admin returns the admin session used for audit reads, logging in when there is none.
func (t *target) admin(ctx context.Context, reset bool) string {
	t.adminMu.Lock()
	defer t.adminMu.Unlock()
	if reset {
		t.adminTok = ""
		return ""
	}
	if t.adminTok == "" {
		a := t.client(false)
		code, b, err := a.do(ctx, "POST", "/auth/login", "", map[string]string{"username": t.st.AdminUser, "password": t.st.AdminPassword})
		if err == nil && code/100 == 2 {
			var env struct {
				Data struct {
					Token string `json:"token"`
				} `json:"data"`
			}
			_ = json.Unmarshal(b, &env)
			t.adminTok = env.Data.Token
		}
	}
	return t.adminTok
}

// record classifies one outcome: expected, http_<code>, timeout or net.
func (t *target) record(k opKind, start time.Time, code int, err error) string {
	lat := time.Since(start)
	class := "ok"
	switch {
	case err != nil && (errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Client.Timeout")):
		class = "timeout"
	case err != nil && errors.Is(err, context.Canceled):
		return "canceled" // shutdown, not an outcome
	case err != nil:
		class = "net"
	case len(k.expect) > 0 && slices.Contains(k.expect, code):
		class = "ok"
	case len(k.expect) > 0 || code/100 != 2:
		class = "http_" + strconv.Itoa(code)
	}
	t.stats.add(k.name, class, lat)
	if class != "ok" {
		detail := ""
		if err != nil {
			detail = err.Error()
		}
		t.events.write(fmt.Sprintf("%d\t%s\t%s\t%s", time.Now().UnixMilli(), k.name, class, oneLine(detail)))
	}
	return class
}

// run executes one lane's writes in order. Each write is logged as "intent"
// before it is sent and then as ack (2xx), refused (4xx: the server said no)
// or unknown (no answer, timeout or 5xx: it may or may not have been applied).
func (l *lane) run(ctx context.Context) {
	t := l.t
	for {
		var name string
		select {
		case <-ctx.Done():
			return
		case name = <-l.q:
		}
		if t.stopped.Load() {
			continue
		}
		l.seq++
		tok := t.st.MachineTokens[l.rng.IntN(len(t.st.MachineTokens))]
		val := fmt.Sprintf("%s-%s-%d-%d-%016x", t.name, t.runTag, l.id, l.seq, l.rng.Uint64())
		a := t.client(l.rng.Float64()*100 < t.newConnPct)
		if name == "delete" && len(l.created) == 0 {
			name = "update"
		}
		k := opKind{name: name}
		var id int64
		var method, path string
		var body any
		sname := "-"
		switch name {
		case "update", "rotate":
			p := l.pool[l.rng.IntN(len(l.pool))]
			id, method, path = p.ID, "PUT", fmt.Sprintf("/api/v1/secrets/%d", p.ID)
			body = map[string]string{"value": val}
			if name == "rotate" {
				method, path, body = "POST", path+"/rotate", map[string]string{"new_value": val}
			}
		case "create":
			method, path = "POST", "/api/v1/secrets"
			sname = fmt.Sprintf("soak-%s-%d-%d", t.runTag, l.id, l.seq)
			body = map[string]any{"name": sname, "value": val,
				"type": "generic", "project_id": t.st.ProjectID, "environment_id": t.st.EnvID}
		case "delete":
			i := l.rng.IntN(len(l.created))
			id = l.created[i]
			l.created = slices.Delete(l.created, i, i+1)
			method, path, val = "DELETE", fmt.Sprintf("/api/v1/secrets/%d", id), deletedMark
		}
		t.ledgerLine(l, name, id, sname, "intent", val, 0)
		start := time.Now()
		code, b, err := a.do(ctx, method, path, tok, body)
		class := t.record(k, start, code, err)
		phase := "unknown"
		switch {
		case class == "canceled":
		case err == nil && code/100 == 2:
			phase = "ack"
		case err == nil && code/100 == 4:
			phase = "refused"
		}
		if name == "create" && phase == "ack" {
			var env struct {
				Data struct {
					ID int64 `json:"id"`
				} `json:"data"`
			}
			if json.Unmarshal(b, &env) == nil && env.Data.ID > 0 {
				id = env.Data.ID
				l.created = append(l.created, id)
			}
		}
		t.ledgerLine(l, name, id, sname, phase, val, code)
	}
}

// deletedMark is the ledger value of a delete.
const deletedMark = "<deleted>"

// ledgerLine: unix_ms lane seq op secret_id secret_name phase value_hash http_code run.
// The id of a create is known only from its answer; the name lets verify find
// a create whose answer was lost. The run tag keeps (lane, seq) unique when a
// restarted generator appends to the same ledger.
func (t *target) ledgerLine(l *lane, op string, id int64, sname, phase, val string, code int) {
	t.ledger.write(fmt.Sprintf("%d\t%d\t%d\t%s\t%d\t%s\t%s\t%s\t%d\t%s", time.Now().UnixMilli(), l.id, l.seq, op, id, sname, phase, valueHash(val), code, t.runTag))
}

func valueHash(v string) string {
	if v == deletedMark {
		return v
	}
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:8])
}

// auditMonitor asks the server for its incremental audit verdict once a minute,
// as a monitoring system would, and keeps the answer.
func (t *target) auditMonitor(ctx context.Context) {
	lg, err := openLineLog(filepath.Join(t.out, "audit-verify.tsv"), 0)
	if err != nil {
		logf("%s: audit monitor: %v", t.name, err)
		return
	}
	defer lg.close()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		a := t.client(false)
		code, b, err := a.do(ctx, "GET", "/api/v1/audit/verify", t.admin(ctx, false), nil)
		if code == http.StatusUnauthorized {
			t.admin(ctx, true)
		}
		if ctx.Err() != nil {
			return // shutdown, not a verdict
		}
		var env struct {
			Data struct {
				Status   string `json:"status"`
				HeadID   int64  `json:"head_id"`
				Chained  int64  `json:"chained_events"`
				LastFull string `json:"last_full_verification_at"`
			} `json:"data"`
		}
		_ = json.Unmarshal(b, &env)
		msg := ""
		if err != nil {
			msg = oneLine(err.Error())
		}
		d := env.Data
		lg.write(fmt.Sprintf("%d\t%d\t%s\t%d\t%d\t%s\t%s", time.Now().Unix(), code, d.Status, d.HeadID, d.Chained, d.LastFull, msg))
	}
}

// healthProbe checks every target's /health every 10 s on a new connection.
// A round where every target fails is a break of the generator's own network
// (breaks.tsv) and does not count against the servers. A target that fails for
// downAfter while another answers (or alone, with a single target) is down:
// its load stops, everything is kept and nothing is restarted.
func healthProbe(ctx context.Context, ts []*target, out string, downAfter time.Duration) {
	br, err := openLineLog(filepath.Join(out, "breaks.tsv"), 0)
	if err != nil {
		logf("health probe: %v", err)
		return
	}
	defer br.close()
	failSince := make([]time.Time, len(ts))
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		fails := 0
		okNow := make([]bool, len(ts))
		for i, t := range ts {
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			code, _, err := t.client(true).do(c, "GET", "/health", "", nil)
			cancel()
			okNow[i] = err == nil && code == http.StatusOK
			if !okNow[i] {
				fails++
			}
		}
		if fails == len(ts) && len(ts) > 1 {
			br.write(fmt.Sprintf("%d\tall_targets_unreachable", now.Unix()))
			continue
		}
		for i, t := range ts {
			switch {
			case okNow[i]:
				failSince[i] = time.Time{}
			case failSince[i].IsZero():
				failSince[i] = now
			case now.Sub(failSince[i]) >= downAfter && !t.stopped.Load():
				t.stopped.Store(true)
				msg := fmt.Sprintf("%s: /health failing since %s: load stopped, nothing restarted", t.name, failSince[i].UTC().Format(time.RFC3339))
				logf("STOP %s", msg)
				_ = os.WriteFile(filepath.Join(t.out, "STOPPED"), []byte(msg+"\n"), 0o600)
			}
		}
	}
}

// ---------------------------------------------------------------- per-minute stats

type agg struct {
	classes map[string]int
	lat     []float64 // ms, completed requests only
}

type minuteStats struct {
	mu      sync.Mutex
	ops     map[string]*agg
	file    *lineLog
	traffic *lineLog
	last    [3]int64 // wire totals at the previous flush: in, out, conns
}

func newMinuteStats() *minuteStats { return &minuteStats{ops: map[string]*agg{}} }

func (m *minuteStats) add(op, class string, lat time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.ops[op]
	if a == nil {
		a = &agg{classes: map[string]int{}}
		m.ops[op] = a
	}
	a.classes[class]++
	if class != "saturated" {
		a.lat = append(a.lat, float64(lat.Microseconds())/1000)
	}
}

func (m *minuteStats) flushLoop(ctx context.Context, t *target) {
	var err error
	if m.file, err = openLineLog(filepath.Join(t.out, "load-minutes.tsv"), 0); err != nil {
		logf("%s: stats: %v", t.name, err)
		return
	}
	if m.traffic, err = openLineLog(filepath.Join(t.out, "traffic.tsv"), 0); err != nil {
		logf("%s: stats: %v", t.name, err)
		return
	}
	for {
		now := time.Now()
		select {
		case <-ctx.Done():
			return
		case <-time.After(now.Truncate(time.Minute).Add(time.Minute).Sub(now)):
		}
		m.flush(t, time.Now())
	}
}

// flush writes one line per op for the minute that just ended:
// unix_minute op count ok p50_ms p99_ms classes(k=v,...)
// and one traffic line: unix_minute bytes_in bytes_out connections_opened.
func (m *minuteStats) flush(t *target, now time.Time) {
	m.mu.Lock()
	ops := m.ops
	m.ops = map[string]*agg{}
	m.mu.Unlock()
	if m.file == nil {
		return
	}
	minute := now.Add(-time.Second).Truncate(time.Minute).Unix()
	cur := [3]int64{t.wire.in.Load(), t.wire.out.Load(), t.wire.conns.Load()}
	m.traffic.write(fmt.Sprintf("%d\t%d\t%d\t%d", minute, cur[0]-m.last[0], cur[1]-m.last[1], cur[2]-m.last[2]))
	m.last = cur
	names := make([]string, 0, len(ops))
	for n := range ops {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		a := ops[n]
		slices.Sort(a.lat)
		count, cls := 0, make([]string, 0, len(a.classes))
		for c, v := range a.classes {
			count += v
			cls = append(cls, c+"="+strconv.Itoa(v))
		}
		slices.Sort(cls)
		m.file.write(fmt.Sprintf("%d\t%s\t%d\t%d\t%.1f\t%.1f\t%s", minute, n, count, a.classes["ok"],
			nearestRank(a.lat, 50), nearestRank(a.lat, 99), strings.Join(cls, ",")))
	}
}

func nearestRank(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	r := int(p/100*float64(len(sorted)) + 0.999999)
	return sorted[min(max(r, 1), len(sorted))-1]
}

// ---------------------------------------------------------------- files

// lineLog appends lines to a file from several goroutines, flushed every
// write (the ledger must survive a crash of the generator). perMinuteCap > 0
// keeps at most that many lines per minute and notes how many it dropped.
type lineLog struct {
	mu      sync.Mutex
	f       *os.File
	w       *bufio.Writer
	capMin  int
	minute  int64
	n       int
	dropped int
}

func openLineLog(path string, perMinuteCap int) (*lineLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- operator-chosen output dir
	if err != nil {
		return nil, err
	}
	return &lineLog{f: f, w: bufio.NewWriter(f), capMin: perMinuteCap}, nil
}

func (l *lineLog) write(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.capMin > 0 {
		m := time.Now().Unix() / 60
		if m != l.minute {
			if l.dropped > 0 {
				_, _ = fmt.Fprintf(l.w, "%d\t-\tdropped\t%d lines over the per-minute cap\n", l.minute*60000, l.dropped)
			}
			l.minute, l.n, l.dropped = m, 0, 0
		}
		if l.n++; l.n > l.capMin {
			l.dropped++
			return
		}
	}
	_, _ = l.w.WriteString(line + "\n")
	_ = l.w.Flush()
}

func (l *lineLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.w.Flush()
	_ = l.f.Close()
}

func oneLine(s string) string {
	s = strings.NewReplacer("\t", " ", "\n", " ").Replace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
