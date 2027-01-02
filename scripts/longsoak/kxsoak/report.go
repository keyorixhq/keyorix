package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Quantities that must stay flat however long the server runs, and the ones
// that grow with the data it keeps. A flat quantity with a real slope is what
// the report exists to find.
var (
	flatCols = []string{"rss_kb", "heap_inuse_bytes", "goroutines", "fds", "threads", "pool_in_use", "pg_conns", "pg_rss_kb", "sessions_live"}
	dataCols = []string{"db_bytes", "wal_bytes", "audit_rows", "versions_live", "access_logs_live", "disk_used_kb"}
)

// series is one server's collect.tsv, restricted to its window.
type series struct {
	name    string
	cols    map[string]int
	rows    [][]float64 // NaN where the sample was missing ("-")
	events  []event
	load    map[int64]map[string]int // minute -> load outcome class -> count
	traffic [3]float64               // generator bytes in, bytes out, connections opened in the window
	breaks  []int64
}

type event struct {
	ts   int64
	kind string
	text string
}

func (s *series) col(name string) []float64 {
	i, ok := s.cols[name]
	out := make([]float64, len(s.rows))
	for j, r := range s.rows {
		if !ok || i >= len(r) {
			out[j] = math.NaN()
		} else {
			out[j] = r[i]
		}
	}
	return out
}

type fit struct {
	slope, se, spread, intercept float64
	n                            int
}

// ols fits y = a + b*x over the points where both are numbers; se is the
// standard error of b, spread the standard deviation of the residuals.
func ols(x, y []float64) fit {
	var xs, ys []float64
	for i := range x {
		if !math.IsNaN(x[i]) && !math.IsNaN(y[i]) {
			xs, ys = append(xs, x[i]), append(ys, y[i])
		}
	}
	n := float64(len(xs))
	if n < 3 {
		return fit{n: len(xs), slope: math.NaN(), se: math.NaN()}
	}
	var mx, my float64
	for i := range xs {
		mx, my = mx+xs[i], my+ys[i]
	}
	mx, my = mx/n, my/n
	var sxx, sxy float64
	for i := range xs {
		sxx += (xs[i] - mx) * (xs[i] - mx)
		sxy += (xs[i] - mx) * (ys[i] - my)
	}
	if sxx == 0 {
		return fit{n: len(xs), slope: math.NaN(), se: math.NaN()}
	}
	b := sxy / sxx
	a := my - b*mx
	var sse float64
	for i := range xs {
		r := ys[i] - a - b*xs[i]
		sse += r * r
	}
	return fit{slope: b, intercept: a, se: math.Sqrt(sse / (n - 2) / sxx), spread: math.Sqrt(sse / (n - 2)), n: len(xs)}
}

// significant: the slope is at least 3 standard errors from zero.
func (f fit) significant() bool { return !math.IsNaN(f.slope) && math.Abs(f.slope) > 3*f.se }

// histPercentile reads percentile p (0..1) from cumulative bucket counts with
// upper bounds les (last +Inf), interpolating linearly inside a bucket.
func histPercentile(les, cum []float64, p float64) float64 {
	if len(cum) == 0 || cum[len(cum)-1] <= 0 {
		return math.NaN()
	}
	rank := p * cum[len(cum)-1]
	lo, prev := 0.0, 0.0
	for i, c := range cum {
		if c >= rank {
			if math.IsInf(les[i], 1) {
				return lo // beyond the last finite bound: report the bound
			}
			if c == prev {
				return les[i]
			}
			return lo + (les[i]-lo)*(rank-prev)/(c-prev)
		}
		if !math.IsInf(les[i], 1) {
			lo = les[i]
		}
		prev = c
	}
	return lo
}

func runReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	var servers, windows multiFlag
	fs.Var(&servers, "server", "NAME=DIR with collect.tsv and events.tsv; repeat (two: light and heavy)")
	fs.Var(&windows, "window", "NAME=FROM-TO unix seconds: only this part of NAME's samples (optional, repeatable)")
	loadDir := fs.String("load", "", "load output directory (NAME/load-minutes.tsv, breaks.tsv); optional")
	out := fs.String("out", "", "report directory (report.md, index.html, graphs)")
	warmup := fs.Duration("warmup", time.Hour, "samples in the first part of each window left out of the fits")
	heavyRate := fs.Float64("project-rate", 0, "requests per second used for the 14-day projection (default: the heaviest server's measured rate)")
	_ = fs.Parse(args)
	if len(servers) == 0 || *out == "" {
		return errors.New("-server and -out are required")
	}
	win := map[string][2]int64{}
	for _, w := range windows {
		n, r, _ := strings.Cut(w, "=")
		a, b, _ := strings.Cut(r, "-")
		from, _ := strconv.ParseInt(a, 10, 64)
		to, _ := strconv.ParseInt(b, 10, 64)
		win[n] = [2]int64{from, to}
	}
	var ss []*series
	for _, spec := range servers {
		name, dir, ok := strings.Cut(spec, "=")
		if !ok {
			return fmt.Errorf("-server %q: want NAME=DIR", spec)
		}
		s, err := loadSeries(name, dir, *loadDir, win[name])
		if err != nil {
			return err
		}
		ss = append(ss, s)
	}
	if err := os.MkdirAll(filepath.Join(*out, "graphs"), 0o750); err != nil {
		return err
	}
	md := buildReport(ss, *warmup, *heavyRate)
	graphs, err := writeGraphs(ss, filepath.Join(*out, "graphs"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "report.md"), []byte(md), 0o600); err != nil {
		return err
	}
	var idx strings.Builder
	idx.WriteString("<!doctype html><meta charset=utf-8><title>long soak report</title><body style=\"font-family:sans-serif;max-width:1000px\">\n")
	idx.WriteString("<pre>" + html.EscapeString(md) + "</pre>\n")
	for _, g := range graphs {
		fmt.Fprintf(&idx, "<p><img src=\"graphs/%s\" alt=\"%s\"></p>\n", g, html.EscapeString(g))
	}
	if err := os.WriteFile(filepath.Join(*out, "index.html"), []byte(idx.String()), 0o600); err != nil {
		return err
	}
	logf("report: %s/report.md, %s/index.html, %d graphs", *out, *out, len(graphs))
	return nil
}

func loadSeries(name, dir, loadDir string, w [2]int64) (*series, error) {
	s := &series{name: name, cols: map[string]int{}, load: map[int64]map[string]int{}}
	f, err := os.Open(filepath.Join(dir, "collect.tsv")) // #nosec G304 -- operator-chosen data dir
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for first := true; sc.Scan(); first = false {
		fl := strings.Split(sc.Text(), "\t")
		if first {
			for i, c := range fl {
				s.cols[c] = i
			}
			continue
		}
		row := make([]float64, len(fl))
		for i, v := range fl {
			if row[i], err = strconv.ParseFloat(v, 64); err != nil {
				row[i] = math.NaN()
			}
		}
		if w[1] > 0 && (int64(row[0]) < w[0] || int64(row[0]) > w[1]) {
			continue
		}
		s.rows = append(s.rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(s.rows) == 0 {
		return nil, fmt.Errorf("%s: no samples in collect.tsv (window %v)", name, w)
	}
	// disk_used_kb: growth of the used space, from the free space the sampler saw.
	if i, ok := s.cols["disk_avail_kb"]; ok {
		s.cols["disk_used_kb"] = len(s.rows[0])
		base := s.rows[0][i]
		for j := range s.rows {
			s.rows[j] = append(s.rows[j], base-s.rows[j][i])
		}
	}
	t0, t1 := int64(s.rows[0][0]), int64(s.rows[len(s.rows)-1][0])
	if b, err := os.ReadFile(filepath.Join(dir, "events.tsv")); err == nil { // #nosec G304 -- operator-chosen data dir
		for l := range strings.Lines(string(b)) {
			fl := strings.SplitN(strings.TrimRight(l, "\n"), "\t", 3)
			ts, err := strconv.ParseInt(fl[0], 10, 64)
			if err != nil || len(fl) < 2 || ts < t0-60 || ts > t1+60 {
				continue
			}
			e := event{ts: ts, kind: fl[1]}
			if len(fl) == 3 {
				e.text = fl[2]
			}
			s.events = append(s.events, e)
		}
	}
	if loadDir == "" {
		return s, nil
	}
	if b, err := os.ReadFile(filepath.Join(loadDir, name, "load-minutes.tsv")); err == nil { // #nosec G304 -- operator-chosen data dir
		for l := range strings.Lines(string(b)) {
			fl := strings.Split(strings.TrimRight(l, "\n"), "\t")
			m, err := strconv.ParseInt(fl[0], 10, 64)
			if err != nil || len(fl) != 7 || m < t0-60 || m > t1 {
				continue
			}
			if s.load[m] == nil {
				s.load[m] = map[string]int{}
			}
			for c := range strings.SplitSeq(fl[6], ",") {
				k, v, _ := strings.Cut(c, "=")
				n, _ := strconv.Atoi(v)
				s.load[m][k] += n
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(loadDir, name, "traffic.tsv")); err == nil { // #nosec G304 -- operator-chosen data dir
		for l := range strings.Lines(string(b)) {
			fl := strings.Split(strings.TrimRight(l, "\n"), "\t")
			m, err := strconv.ParseInt(fl[0], 10, 64)
			if err != nil || len(fl) != 4 || m < t0-60 || m > t1 {
				continue
			}
			for i := range s.traffic {
				v, _ := strconv.ParseFloat(fl[i+1], 64)
				s.traffic[i] += v
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(loadDir, "breaks.tsv")); err == nil { // #nosec G304 -- operator-chosen data dir
		for l := range strings.Lines(string(b)) {
			if ts, err := strconv.ParseInt(strings.SplitN(l, "\t", 2)[0], 10, 64); err == nil && ts >= t0 && ts <= t1 {
				s.breaks = append(s.breaks, ts)
			}
		}
	}
	return s, nil
}

// afterWarmup returns the index of the first sample past the warm-up.
func (s *series) afterWarmup(w time.Duration) int {
	t0 := s.rows[0][0]
	for i, r := range s.rows {
		if r[0]-t0 >= w.Seconds() {
			return i
		}
	}
	return len(s.rows)
}

type growth struct {
	perDay, perMreq fit
	level           float64 // fitted level at the start of the fit
	rise            float64 // fitted rise over the fitted span
}

func (s *series) growthOf(col string, from int) growth {
	y := s.col(col)[from:]
	t := s.col("ts")[from:]
	req := s.col("req_total")[from:]
	days, mreq := make([]float64, len(t)), make([]float64, len(t))
	for i := range t {
		days[i] = (t[i] - t[0]) / 86400
		mreq[i] = (req[i] - req[0]) / 1e6
	}
	g := growth{perDay: ols(days, y), perMreq: ols(mreq, y)}
	g.level = g.perDay.intercept
	if n := len(days); n > 0 {
		g.rise = g.perDay.slope * days[n-1]
	}
	return g
}

// classify says what drives a quantity's growth from two servers that differ
// only in request rate: if the per-request slopes agree it follows requests,
// if the per-day slopes agree it follows time.
func classify(gs []growth) string {
	sig := 0
	for _, g := range gs {
		if g.perDay.significant() && g.perDay.slope > 0 { // falling is not growth
			sig++
		}
	}
	switch {
	case sig == 0:
		return "flat"
	case len(gs) < 2:
		return "grows (one server: driver not separable)"
	}
	near := func(a, b float64) bool { return a != 0 && b/a >= 0.5 && b/a <= 2 }
	l, h := gs[0], gs[len(gs)-1]
	switch {
	case near(l.perMreq.slope, h.perMreq.slope) && !near(l.perDay.slope, h.perDay.slope):
		return "follows requests"
	case near(l.perDay.slope, h.perDay.slope) && !near(l.perMreq.slope, h.perMreq.slope):
		return "follows time"
	case sig == 1:
		return "grows on one server only"
	default:
		return "mixed"
	}
}

func buildReport(ss []*series, warmup time.Duration, projRate float64) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("# Long soak report\n")
	p("Generated %s. Warm-up left out of the fits: %s. Endurance only: no number here is a performance claim.\n", time.Now().UTC().Format(time.RFC3339), warmup)
	p("## Servers\n")
	p("| server | from | to | hours | requests | mean rps | samples |")
	p("|---|---|---|---|---|---|---|")
	heaviest := 0.0
	for _, s := range ss {
		t, req := s.col("ts"), s.col("req_total")
		h := (t[len(t)-1] - t[0]) / 3600
		n := req[len(req)-1] - req[0]
		rps := n / math.Max(h*3600, 1)
		heaviest = math.Max(heaviest, rps)
		p("| %s | %s | %s | %.2f | %.0f | %.2f | %d |", s.name, unixUTC(t[0]), unixUTC(t[len(t)-1]), h, n, rps, len(t))
	}
	if projRate == 0 {
		projRate = heaviest
	}
	p("\n## Growth after warm-up\n")
	p("Slope ± standard error; spread = standard deviation of the residuals. Significant = slope beyond 3 standard errors.\n")
	p("| quantity | expected | server | level | per day | per M requests | spread | class |")
	p("|---|---|---|---|---|---|---|---|")
	var flagged []string
	gsByCol := map[string][]growth{}
	for _, group := range [][]string{flatCols, dataCols} {
		expected := "flat"
		if len(group) > 0 && group[0] == dataCols[0] {
			expected = "data-driven"
		}
		for _, col := range group {
			var gs []growth
			for _, s := range ss {
				if _, ok := s.cols[col]; !ok {
					continue
				}
				gs = append(gs, s.growthOf(col, s.afterWarmup(warmup)))
			}
			if len(gs) == 0 {
				continue
			}
			gsByCol[col] = gs
			class := classify(gs)
			for i, g := range gs {
				p("| %s | %s | %s | %s | %s | %s | %s | %s |", col, expected, ss[i].name, num(g.level),
					pm(g.perDay), pm(g.perMreq), num(g.perDay.spread), class)
				// A flat quantity is flagged when its slope is real and the rise over
				// the fitted span is at least 10% of its level (or 3 spreads, for small
				// counts such as fds that start near a fixed value).
				if expected == "flat" && g.perDay.significant() && g.rise > 0 &&
					(g.rise >= 0.10*math.Abs(g.level) || (g.level < 1000 && g.rise >= math.Max(3*g.perDay.spread, 20))) {
					flagged = append(flagged, fmt.Sprintf("%s on %s: rises %s over the fit (level %s, %s/day, %s/M requests): %s",
						col, ss[i].name, num(g.rise), num(g.level), num(g.perDay.slope), num(g.perMreq.slope), class))
				}
			}
		}
	}
	p("\n## Unexpected growth\n")
	if len(flagged) == 0 {
		p("None: every quantity that should be flat stayed within its noise.")
	}
	for _, f := range flagged {
		p("- UNEXPECTED GROWTH %s", f)
	}
	p("\n## 14-day projection at %.1f requests per second (%.1f M requests)\n", projRate, projRate*14*86400/1e6)
	for _, col := range dataCols {
		gs := gsByCol[col]
		if len(gs) == 0 {
			continue
		}
		g := gs[len(gs)-1]
		p("- %s: +%s if it follows requests (per-M slope of %s), +%s if it follows time (per-day slope × 14)", col,
			num(g.perMreq.slope*projRate*14*86400/1e6), ss[len(gs)-1].name, num(g.perDay.slope*14))
	}
	p("\n## Traffic between the generator and the server\n")
	p("TCP payload including TLS records and handshakes, counted on the generator (traffic.tsv); TCP/IP headers add a few percent.\n")
	p("| server | GB in | GB out | bytes per request (in / out) | connections opened | mean Mbit/s (in + out) | 14 days at the projection rate, GB (in + out) |")
	p("|---|---|---|---|---|---|---|")
	for _, s := range ss {
		tr := s.traffic
		if tr[0]+tr[1] == 0 {
			continue
		}
		t, req := s.col("ts"), s.col("req_total")
		n := math.Max(req[len(req)-1]-req[0], 1)
		secs := math.Max(t[len(t)-1]-t[0], 1)
		p("| %s | %.3f | %.3f | %.0f / %.0f | %.0f | %.3f | %.1f |", s.name, tr[0]/1e9, tr[1]/1e9, tr[0]/n, tr[1]/n, tr[2],
			(tr[0]+tr[1])*8/secs/1e6, (tr[0]+tr[1])/n*projRate*14*86400/1e9)
	}
	p("\n## Latency, server side (histogram of keyorix_http_request_duration_seconds)\n")
	p("| server | window | p50 ms | p99 ms | requests |")
	p("|---|---|---|---|---|")
	for _, s := range ss {
		from := s.afterWarmup(warmup)
		span := min(60, (len(s.rows)-from)/3) // first/last hour, or thirds of a short run
		if span < 2 {
			continue
		}
		for _, w := range []struct {
			label string
			a, z  int
		}{{"first", from, from + span}, {"last", len(s.rows) - 1 - span, len(s.rows) - 1}} {
			p50, p99, n := s.latency(w.a, w.z)
			p("| %s | %s %d min | %.1f | %.1f | %.0f |", s.name, w.label, span, p50*1000, p99*1000, n)
		}
	}
	p("\nClient-side latency is in the load output (load-minutes.tsv); it includes the network and the generator and is not used to judge drift.")
	p("\n## Audit checkpoints and re-walks\n")
	for _, s := range ss {
		var ck, rw int
		for _, e := range s.events {
			switch e.kind {
			case "checkpoint":
				ck++
			case "rewalk_complete":
				rw++
			case "checkpoint_config":
				p("- %s: %s", s.name, e.text)
			}
		}
		okC, errC, dur := s.col("ckpt_ok"), s.col("ckpt_err"), s.col("ckpt_dur_sum")
		runs := last(okC) + last(errC) - first(okC) - first(errC)
		mean := math.NaN()
		if runs > 0 {
			mean = (last(dur) - first(dur)) / runs
		}
		p("- %s: %d checkpoints written, %d full re-walk cycles completed, scheduler runs %.0f (errors %.0f), mean run %.3f s, longest %.3f s", s.name, ck, rw, runs, last(errC)-first(errC), mean, longestRun(okC, errC, dur))
		for _, e := range s.events {
			if e.kind == "checkpoint" || e.kind == "rewalk_complete" {
				p("  - %s %s %s", unixUTC(float64(e.ts)), e.kind, e.text)
			}
		}
	}
	p("\n## Errors by kind\n")
	for _, s := range ss {
		r5, r429 := s.col("req_5xx"), s.col("req_429")
		kinds := map[string]int{}
		for _, e := range s.events {
			if e.kind == "panic" || e.kind == "error" || e.kind == "STOP" {
				kinds[e.kind]++
			}
		}
		loadK := map[string]int{}
		for _, m := range s.load {
			for k, v := range m {
				if k != "ok" {
					loadK[k] += v
				}
			}
		}
		p("- %s: server 5xx %.0f, 429 %.0f, journal %v, load non-ok outcomes %v, generator breaks %d", s.name, last(r5)-first(r5), last(r429)-first(r429), kinds, loadK, len(s.breaks))
	}
	p("\n## Gaps\n")
	gaps := 0
	for _, s := range ss {
		t := s.col("ts")
		for i := 1; i < len(t); i++ {
			if t[i]-t[i-1] > 90 {
				gaps++
				p("- %s: no sample from %s to %s (%.0f s)", s.name, unixUTC(t[i-1]), unixUTC(t[i]), t[i]-t[i-1])
			}
		}
		for _, c := range []string{"rss_kb", "req_total", "db_bytes"} {
			miss := 0
			for _, v := range s.col(c) {
				if math.IsNaN(v) {
					miss++
				}
			}
			if miss > 0 {
				gaps++
				p("- %s: %d samples without %s", s.name, miss, c)
			}
		}
		for _, e := range s.events {
			if e.kind == "STOP" {
				gaps++
				p("- %s: STOP at %s: %s", s.name, unixUTC(float64(e.ts)), e.text)
			}
		}
	}
	if gaps == 0 {
		p("None.")
	}
	return b.String()
}

// latency reads p50/p99 (seconds) from the histogram counts between samples a and z.
func (s *series) latency(a, z int) (p50, p99, n float64) {
	les, cum := s.bucketDelta(a, z)
	if len(cum) == 0 {
		return math.NaN(), math.NaN(), 0
	}
	return histPercentile(les, cum, 0.5), histPercentile(les, cum, 0.99), cum[len(cum)-1]
}

func (s *series) bucketDelta(a, z int) (les, cum []float64) {
	type kv struct {
		le  float64
		col int
	}
	var bs []kv
	for c, i := range s.cols {
		if v, ok := strings.CutPrefix(c, "dur_le_"); ok {
			le, err := strconv.ParseFloat(v, 64)
			if v == "+Inf" {
				le, err = math.Inf(1), nil
			}
			if err == nil {
				bs = append(bs, kv{le, i})
			}
		}
	}
	slices.SortFunc(bs, func(x, y kv) int { return cmpF(x.le, y.le) })
	for _, k := range bs {
		d := s.rows[z][k.col] - s.rows[a][k.col]
		if math.IsNaN(d) || d < 0 { // a missing sample or a restart reset the counters
			return nil, nil
		}
		les, cum = append(les, k.le), append(cum, d)
	}
	return les, cum
}

func cmpF(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func first(v []float64) float64 {
	for _, x := range v {
		if !math.IsNaN(x) {
			return x
		}
	}
	return math.NaN()
}

func last(v []float64) float64 {
	for _, x := range slices.Backward(v) {
		if !math.IsNaN(x) {
			return x
		}
	}
	return math.NaN()
}

// longestRun is the longest mean run between two samples in which the scheduler
// ran. The collector samples once a minute and the checkpoint interval is far
// longer, so a step holds one run and this is that run's time.
func longestRun(ok, errs, dur []float64) float64 {
	longest := math.NaN()
	prev := -1
	for i := range dur {
		if math.IsNaN(ok[i]) || math.IsNaN(errs[i]) || math.IsNaN(dur[i]) {
			continue
		}
		if prev >= 0 {
			if n := ok[i] + errs[i] - ok[prev] - errs[prev]; n > 0 {
				d := (dur[i] - dur[prev]) / n
				if math.IsNaN(longest) || d > longest {
					longest = d
				}
			}
		}
		prev = i
	}
	return longest
}

func unixUTC(t float64) string { return time.Unix(int64(t), 0).UTC().Format("2006-01-02 15:04Z") }

func pm(f fit) string {
	if math.IsNaN(f.slope) {
		return "-"
	}
	s := num(f.slope) + " ± " + num(f.se)
	if f.significant() {
		s += " *"
	}
	return s
}

func num(v float64) string {
	switch a := math.Abs(v); {
	case math.IsNaN(v):
		return "-"
	case a >= 1e9:
		return fmt.Sprintf("%.2fG", v/1e9)
	case a >= 1e6:
		return fmt.Sprintf("%.2fM", v/1e6)
	case a >= 1e4:
		return fmt.Sprintf("%.1fk", v/1e3)
	case a >= 10 || a == 0:
		return fmt.Sprintf("%.0f", v)
	default:
		return fmt.Sprintf("%.3g", v)
	}
}
