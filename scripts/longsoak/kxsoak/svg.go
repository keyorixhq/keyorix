package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var colors = []string{"#1f77b4", "#d62728", "#2ca02c", "#9467bd"}

type line struct {
	name   string
	xs, ys []float64
}

type mark struct {
	x     float64
	label string
	dash  bool
}

// plotSVG draws lines on shared axes with vertical marks; a self-contained
// SVG file that opens offline.
func plotSVG(title, xlabel string, xTime bool, lines []line, marks []mark) string {
	const w, h, l, r, t, bm = 960.0, 320.0, 80.0, 20.0, 30.0, 45.0
	x0, x1, y0, y1 := math.Inf(1), math.Inf(-1), math.Inf(1), math.Inf(-1)
	for _, ln := range lines {
		for i := range ln.xs {
			if math.IsNaN(ln.xs[i]) || math.IsNaN(ln.ys[i]) {
				continue
			}
			x0, x1 = math.Min(x0, ln.xs[i]), math.Max(x1, ln.xs[i])
			y0, y1 = math.Min(y0, ln.ys[i]), math.Max(y1, ln.ys[i])
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="%.0f" font-family="sans-serif" font-size="11">`+"\n", w, h)
	fmt.Fprintf(&b, `<rect width="100%%" height="100%%" fill="white"/><text x="%.0f" y="18" font-size="13">%s</text>`+"\n", l, esc(title))
	if math.IsInf(x0, 0) {
		b.WriteString(`<text x="400" y="160">no data</text></svg>`)
		return b.String()
	}
	if y0 > 0 && y0 < 0.5*y1 {
		y0 = 0
	}
	if x1 == x0 {
		x1 = x0 + 1
	}
	if y1 == y0 {
		y1, y0 = y0+1, y0-1
	}
	px := func(x float64) float64 { return l + (x-x0)/(x1-x0)*(w-l-r) }
	py := func(y float64) float64 { return h - bm - (y-y0)/(y1-y0)*(h-t-bm) }
	fmt.Fprintf(&b, `<rect x="%.0f" y="%.0f" width="%.0f" height="%.0f" fill="none" stroke="#999"/>`+"\n", l, t, w-l-r, h-t-bm)
	for i := 0; i <= 4; i++ {
		yv := y0 + (y1-y0)*float64(i)/4
		xv := x0 + (x1-x0)*float64(i)/4
		fmt.Fprintf(&b, `<text x="%.0f" y="%.1f" text-anchor="end">%s</text>`, l-4, py(yv)+4, num(yv))
		xl := num(xv)
		if xTime {
			xl = time.Unix(int64(xv), 0).UTC().Format("01-02 15:04")
		}
		fmt.Fprintf(&b, `<text x="%.1f" y="%.0f" text-anchor="middle">%s</text>`+"\n", px(xv), h-bm+14, xl)
	}
	fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" text-anchor="middle">%s</text>`+"\n", l+(w-l-r)/2, h-8, esc(xlabel))
	for _, m := range marks {
		if m.x < x0 || m.x > x1 {
			continue
		}
		dash, col := "", "#bbb"
		if m.dash {
			dash, col = ` stroke-dasharray="4,3"`, "#555"
		}
		fmt.Fprintf(&b, `<line x1="%.1f" x2="%.1f" y1="%.0f" y2="%.0f" stroke="%s"%s><title>%s</title></line>`+"\n", px(m.x), px(m.x), t, h-bm, col, dash, esc(m.label))
	}
	for i, ln := range lines {
		var pts []string
		for j := range ln.xs {
			if math.IsNaN(ln.xs[j]) || math.IsNaN(ln.ys[j]) {
				if len(pts) > 1 {
					fmt.Fprintf(&b, `<polyline fill="none" stroke="%s" stroke-width="1.3" points="%s"/>`+"\n", colors[i%len(colors)], strings.Join(pts, " "))
				}
				pts = pts[:0]
				continue
			}
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", px(ln.xs[j]), py(ln.ys[j])))
		}
		if len(pts) > 0 {
			fmt.Fprintf(&b, `<polyline fill="none" stroke="%s" stroke-width="1.3" points="%s"/>`+"\n", colors[i%len(colors)], strings.Join(pts, " "))
		}
		fmt.Fprintf(&b, `<text x="%.0f" y="18" fill="%s">%s</text>`+"\n", w-r-float64(len(lines)-i)*140, colors[i%len(colors)], esc(ln.name))
	}
	b.WriteString("</svg>\n")
	return b.String()
}

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// writeGraphs draws every measured quantity twice: against time (all servers
// on one axis, checkpoints thin grey, completed re-walks dashed) and against
// the server's own request count.
func writeGraphs(ss []*series, dir string) ([]string, error) {
	var names []string
	cols := append(append([]string{"p99_ms", "rps"}, flatCols...), dataCols...)
	for _, c := range cols {
		var byTime, byReq []line
		var tm, rm []mark
		for _, s := range ss {
			t, req := s.col("ts"), s.col("req_total")
			var y []float64
			switch c {
			case "p99_ms", "rps":
				y = s.perMinute(c)
			default:
				if _, ok := s.cols[c]; !ok {
					continue
				}
				y = s.col(c)
			}
			r0 := first(req)
			rx := make([]float64, len(req))
			for i := range req {
				rx[i] = (req[i] - r0) / 1e6
			}
			byTime = append(byTime, line{s.name, t, y})
			byReq = append(byReq, line{s.name, rx, y})
			for _, e := range s.events {
				if e.kind != "checkpoint" && e.kind != "rewalk_complete" {
					continue
				}
				m := mark{x: float64(e.ts), label: s.name + " " + e.kind, dash: e.kind == "rewalk_complete"}
				tm = append(tm, m)
				for i := range t {
					if t[i] >= m.x {
						m.x = rx[i]
						rm = append(rm, m)
						break
					}
				}
			}
		}
		if len(byTime) == 0 {
			continue
		}
		for _, g := range []struct {
			suffix, xlabel string
			xTime          bool
			lines          []line
			marks          []mark
		}{{"time", "time (UTC)", true, byTime, tm}, {"requests", "million requests served by that server", false, byReq, rm}} {
			name := c + "-" + g.suffix + ".svg"
			if err := os.WriteFile(filepath.Join(dir, name), []byte(plotSVG(c, g.xlabel, g.xTime, g.lines, g.marks)), 0o600); err != nil {
				return nil, err
			}
			names = append(names, name)
		}
	}
	return names, nil
}

// perMinute derives the server-side p99 (ms) or request rate between
// consecutive samples; NaN across a gap or a counter reset.
func (s *series) perMinute(c string) []float64 {
	out := make([]float64, len(s.rows))
	out[0] = math.NaN()
	t, req := s.col("ts"), s.col("req_total")
	for i := 1; i < len(s.rows); i++ {
		switch c {
		case "rps":
			out[i] = (req[i] - req[i-1]) / (t[i] - t[i-1])
			if out[i] < 0 {
				out[i] = math.NaN()
			}
		case "p99_ms":
			les, cum := s.bucketDelta(i-1, i)
			out[i] = math.NaN()
			if len(cum) > 0 && cum[len(cum)-1] > 0 {
				out[i] = histPercentile(les, cum, 0.99) * 1000
			}
		}
	}
	return out
}
