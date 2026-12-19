package retrofit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Oracle names; each is switchable through KX_RETROFIT_ORACLES (comma list, default all).
const (
	OracleGoroutine = "goroutine" // creation-site count grew between the last two passes
	OracleErrLog    = "errlog"    // ERROR-level log line during the replay
	OracleTime      = "time"      // one input far slower than the median input
	OracleMem       = "mem"       // settled heap grew between the last two passes
	OraclePanic     = "panic"     // recovered-panic log line the test never saw
	OracleRace      = "race"      // data race report (runner built with -race)
	OracleReplay    = "replay"    // the replay itself failed or timed out
)

// Classes of a verdict. Anything not Finding is excluded from the failing count.
const (
	ClassFinding       = "unclassified"   // needs triage
	ClassFalsePositive = "false-positive" // allowlisted: the oracle misreads a legitimate state
	ClassHarness       = "harness"        // allowlisted: the harness does this by design
	ClassKnownOpen     = "known-open"     // allowlisted: real, tracked privately, PR stays green
)

// Verdict is one oracle result for one package.
type Verdict struct {
	Pkg, Oracle, Class, Detail, Reason string
}

// AllowRow is one allowlist line: pkg-glob, oracle, regexp over Detail, class, reason.
type AllowRow struct {
	Pkg, Oracle string
	Re          *regexp.Regexp
	Class       string
	Reason      string
}

// ParseAllow reads tab-separated rows; blank and # lines are skipped. A row without a
// reason, with a bad regexp or with an unknown class is an error: an allowlist entry
// must say why.
func ParseAllow(text string) ([]AllowRow, error) {
	var rows []AllowRow
	for i, ln := range strings.Split(text, "\n") {
		if strings.TrimSpace(ln) == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		f := strings.Split(ln, "\t")
		if len(f) < 5 || strings.TrimSpace(f[4]) == "" {
			return nil, fmt.Errorf("allowlist line %d: want pkg, oracle, regexp, class, reason", i+1)
		}
		re, err := regexp.Compile(f[2])
		if err != nil {
			return nil, fmt.Errorf("allowlist line %d: %w", i+1, err)
		}
		switch f[3] {
		case ClassFalsePositive, ClassHarness, ClassKnownOpen:
		default:
			return nil, fmt.Errorf("allowlist line %d: unknown class %q", i+1, f[3])
		}
		rows = append(rows, AllowRow{f[0], f[1], re, f[3], f[4]})
	}
	return rows, nil
}

func classify(rows []AllowRow, v Verdict) Verdict {
	v.Class = ClassFinding
	for _, r := range rows {
		if ok, _ := path.Match(strings.TrimPrefix(r.Pkg, "./"), strings.TrimPrefix(v.Pkg, "./")); ok && r.Oracle == v.Oracle && r.Re.MatchString(v.Detail) {
			v.Class, v.Reason = r.Class, r.Reason
			break
		}
	}
	return v
}

// Enabled reports whether an oracle is on under the comma list (empty = all).
func Enabled(list, oracle string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	for o := range strings.SplitSeq(list, ",") {
		if strings.TrimSpace(o) == oracle {
			return true
		}
	}
	return false
}

// Limits are the thresholds; zero values take the defaults.
type Limits struct {
	TimeFactor float64       // input slower than TimeFactor x median (default 20)
	TimeMin    time.Duration // and slower than this (default 2s)
	MemGrowth  uint64        // heap growth between the last two passes (default 16 MiB)
}

func (l Limits) withDefaults() Limits {
	if l.TimeFactor == 0 {
		l.TimeFactor = 20
	}
	if l.TimeMin == 0 {
		l.TimeMin = 2 * time.Second
	}
	if l.MemGrowth == 0 {
		l.MemGrowth = 16 << 20
	}
	return l
}

// ReadSnapshots loads the JSON lines a replay appended.
func ReadSnapshots(file string) ([]Snapshot, error) {
	f, err := os.Open(file) // #nosec G304 -- runner-supplied snapshot file, never fuzz input
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []Snapshot
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var s Snapshot
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

var (
	digitsRE  = regexp.MustCompile(`[0-9]+`)
	stampRE   = regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)? |^time=\S+ `)
	subtestRE = regexp.MustCompile(`^\s*--- (?:PASS|FAIL): (Fuzz\S*/\S+) \(([0-9.]+)s\)`)
)

// normLine makes two log lines that differ only in numbers or timestamps equal.
func normLine(s string) string {
	s = stampRE.ReplaceAllString(s, "")
	if len(s) > 60 {
		s = s[:60] // lines differing only in a tail (host, id, input text) are one message
	}
	return digitsRE.ReplaceAllString(s, "N")
}

// InputTimes extracts per-input wall times of the fuzz seeds from -test.v output.
func InputTimes(verbose string) map[string]time.Duration {
	out := map[string]time.Duration{}
	for ln := range strings.SplitSeq(verbose, "\n") {
		if m := subtestRE.FindStringSubmatch(ln); m != nil && !strings.HasPrefix(m[1], "FuzzZZZRetrofit/") {
			secs, _ := strconv.ParseFloat(m[2], 64)
			d := time.Duration(secs * float64(time.Second))
			if old, seen := out[m[1]]; !seen || d > old {
				out[m[1]] = d
			}
		}
	}
	return out
}

// Judge applies the enabled oracles to one package's replay. exit is the test binary's
// exit code; verbose its -test.v output (also scanned for race reports).
func Judge(pkg string, snaps []Snapshot, verbose string, exit int, enabled string, lim Limits, allow []AllowRow) []Verdict {
	lim = lim.withDefaults()
	var vs []Verdict
	add := func(oracle, detail string) {
		vs = append(vs, classify(allow, Verdict{Pkg: pkg, Oracle: oracle, Detail: detail}))
	}

	if exit != 0 && Enabled(enabled, OracleRace) && strings.Contains(verbose, "WARNING: DATA RACE") {
		add(OracleRace, "data race reported during the replay")
	} else if exit != 0 && Enabled(enabled, OracleReplay) {
		add(OracleReplay, fmt.Sprintf("replay exited %d: %s", exit, firstFailLine(verbose)))
	}
	if len(snaps) >= 2 {
		prev, last := snaps[len(snaps)-2], snaps[len(snaps)-1]
		if Enabled(enabled, OracleGoroutine) {
			sites := make([]string, 0, len(last.Goroutines))
			for s := range last.Goroutines {
				sites = append(sites, s)
			}
			sort.Strings(sites)
			for _, s := range sites {
				if last.Goroutines[s] > prev.Goroutines[s] {
					add(OracleGoroutine, fmt.Sprintf("%s grew %d -> %d between pass %d and %d", s, prev.Goroutines[s], last.Goroutines[s], prev.Pass, last.Pass))
				}
			}
		}
		if Enabled(enabled, OracleMem) && last.Heap > prev.Heap && last.Heap-prev.Heap > lim.MemGrowth {
			add(OracleMem, fmt.Sprintf("settled heap grew %d MiB between pass %d and %d", (last.Heap-prev.Heap)>>20, prev.Pass, last.Pass))
		}
	}
	if len(snaps) >= 1 {
		last := snaps[len(snaps)-1]
		if Enabled(enabled, OracleErrLog) {
			for _, l := range distinct(last.ErrLines) {
				add(OracleErrLog, l)
			}
		}
		if Enabled(enabled, OraclePanic) {
			for _, l := range distinct(last.PanicLines) {
				add(OraclePanic, l)
			}
		}
	}
	if Enabled(enabled, OracleTime) {
		vs = append(vs, judgeTimes(pkg, verbose, lim, allow)...)
	}
	return vs
}

func firstFailLine(verbose string) string {
	for ln := range strings.SplitSeq(verbose, "\n") {
		if strings.HasPrefix(ln, "--- FAIL") || strings.HasPrefix(ln, "panic:") || strings.Contains(ln, "FAIL") {
			return strings.TrimSpace(ln)
		}
	}
	return "no failure line"
}

func distinct(lines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		if k := normLine(l); !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	return out
}

func judgeTimes(pkg, verbose string, lim Limits, allow []AllowRow) []Verdict {
	times := InputTimes(verbose)
	if len(times) < 3 {
		return nil
	}
	all := make([]time.Duration, 0, len(times))
	for _, d := range times {
		all = append(all, d)
	}
	slices.Sort(all)
	med := max(all[len(all)/2],
		// the test log has 10 ms resolution
		10*time.Millisecond)
	limit := max(time.Duration(float64(med)*lim.TimeFactor), lim.TimeMin)
	names := make([]string, 0, len(times))
	for n := range times {
		names = append(names, n)
	}
	sort.Strings(names)
	var vs []Verdict
	for _, n := range names {
		if times[n] > limit {
			vs = append(vs, classify(allow, Verdict{Pkg: pkg, Oracle: OracleTime,
				Detail: fmt.Sprintf("%s took %v, limit %v (median %v)", n, times[n], limit, med)}))
		}
	}
	return vs
}
