// Package leakcheck is an opt-in goroutine-leak gate for a package's TestMain.
//
// Wire it as the last line of a TestMain (or as the whole TestMain):
//
//	func TestMain(m *testing.M) { leakcheck.Main(m) }
//	// or, inside an existing TestMain:  code := leakcheck.Run(m)
//
// With the environment variable KX_LEAKCHECK unset (or not "1") Run is exactly
// m.Run(): no goroutine, no profile, no output, same exit code. With
// KX_LEAKCHECK=1 it runs the tests, gives the process a bounded settle time
// (KX_LEAKCHECK_SETTLE, a time.Duration, default 3s), then looks for leaks with
// two detectors that need no control over the scheduler:
//
//   - the Go 1.27 "goroutineleak" pprof profile: a garbage-collection based
//     PROOF that a goroutine is blocked on a channel, mutex, WaitGroup, Cond or
//     select that no runnable goroutine can still reach, so it can never run
//     again. It has no false positives, but it only sees goroutines blocked on
//     such primitives that are unreachable. A goroutine blocked on a primitive
//     that something live still references (an http server's accept loop, a
//     ticker loop that is only waiting for a stop channel nobody closes), or a
//     goroutine that is merely slow or sleeping, is not reported.
//   - go.uber.org/goleak: every goroutine still alive that is not the runtime's
//     or the testing package's own. Much broader and noisier; it finds the
//     leaks the profile cannot prove (reachable-but-never-signalled). Disable
//     with KX_LEAKCHECK_GOLEAK=0.
//
// Both detectors skip goroutines whose stack contains an allowlist entry (a fully qualified function name)
// (allowlist.d/<slug>.tsv, one file per entry holding one "function<TAB>reason" row, the slug being
// the function name with each run of non-alphanumerics replaced by "_"; an entry without
// a reason or a file whose name does not match its key is a startup failure). On a finding Run prints a short summary to
// stderr (package, detector, count, top frames) and returns a non-zero code.
//
// Test-only: nothing outside *_test.go files may import this package.
package leakcheck

import (
	"embed"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
)

//go:embed allowlist.d/*.tsv
var allowlistFS embed.FS

const (
	envEnable = "KX_LEAKCHECK"
	envSettle = "KX_LEAKCHECK_SETTLE"
	envGoleak = "KX_LEAKCHECK_GOLEAK"

	defaultSettle = 3 * time.Second
	pollEvery     = 100 * time.Millisecond
)

// Main is Run followed by os.Exit.
func Main(m *testing.M) { os.Exit(Run(m)) }

// Run runs the package's tests and, only when KX_LEAKCHECK=1, the leak check.
// It returns the exit code the caller should pass to os.Exit.
func Run(m *testing.M) int { return Check(m.Run()) }

// Check is the leak check alone, for a TestMain that has its own cleanup after
// m.Run (stop the goroutines it started first, then call Check with the code).
// With KX_LEAKCHECK unset it returns code unchanged.
func Check(code int) int {
	if os.Getenv(envEnable) != "1" {
		return code
	}
	pkg := "?"
	if len(os.Args) > 0 {
		pkg = os.Args[0]
	}
	if wd, err := os.Getwd(); err == nil {
		pkg = wd
	}
	if n := report(os.Stderr, pkg, settleTime(), os.Getenv(envGoleak) != "0"); n > 0 && code == 0 {
		code = 1
	}
	return code
}

func settleTime() time.Duration {
	if v := os.Getenv(envSettle); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return defaultSettle
}

// Entry is one allowlist row.
type Entry struct{ Substr, Reason string }

// ParseAllowlist parses allowlist text. Blank lines and lines starting with #
// are ignored; every other line must be "substring<TAB>reason" with both parts
// non-empty.
func ParseAllowlist(text string) ([]Entry, error) {
	var out []Entry
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		sub, reason, ok := strings.Cut(line, "\t")
		sub, reason = strings.TrimSpace(sub), strings.TrimSpace(reason)
		if !ok || sub == "" || reason == "" {
			return nil, fmt.Errorf("allowlist line %d: want \"substring<TAB>reason\", got %q", i+1, line)
		}
		out = append(out, Entry{sub, reason})
	}
	return out, nil
}

var nonAlnumRe = regexp.MustCompile(`[^A-Za-z0-9]+`)

// Slug is the file name stem an allowlist entry's key must have in allowlist.d.
func Slug(key string) string { return strings.Trim(nonAlnumRe.ReplaceAllString(key, "_"), "_") }

// LoadAllowlist reads the embedded allowlist.d fragments: one file per entry, one row
// per file, and the file name must be Slug(key).tsv so two PRs adding entries never
// touch the same file.
func LoadAllowlist() ([]Entry, error) {
	files, err := allowlistFS.ReadDir("allowlist.d")
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, f := range files {
		b, err := allowlistFS.ReadFile("allowlist.d/" + f.Name())
		if err != nil {
			return nil, err
		}
		es, err := ParseAllowlist(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name(), err)
		}
		if len(es) != 1 {
			return nil, fmt.Errorf("%s: want exactly one entry, got %d", f.Name(), len(es))
		}
		if want := Slug(es[0].Substr) + ".tsv"; f.Name() != want {
			return nil, fmt.Errorf("%s: file name does not match its key %q (want %s)", f.Name(), es[0].Substr, want)
		}
		out = append(out, es[0])
	}
	return out, nil
}

// Group is one goroutine stack (with its goroutine count) from the profile.
type Group struct {
	Count int
	Stack string // the "#" lines, function and file:line, outermost last
}

// ParseLeakProfile parses a goroutineleak profile written with debug=1.
func ParseLeakProfile(text string) []Group {
	var groups []Group
	var cur *Group
	for line := range strings.SplitSeq(text, "\n") {
		switch {
		case strings.HasPrefix(line, "#"):
			if cur != nil {
				cur.Stack += line + "\n"
			}
		case line != "" && line[0] >= '0' && line[0] <= '9':
			n, _, _ := strings.Cut(line, " ")
			c, _ := strconv.Atoi(n)
			groups = append(groups, Group{Count: c})
			cur = &groups[len(groups)-1]
		default:
			// header ("goroutineleak profile: total N") or blank separator
		}
	}
	return groups
}

func allowed(stack string, al []Entry) (Entry, bool) {
	for _, e := range al {
		if strings.Contains(stack, e.Substr) {
			return e, true
		}
	}
	return Entry{}, false
}

// FindLeaks returns the goroutineleak groups that are not allowlisted.
func FindLeaks(al []Entry) []Group {
	p := pprof.Lookup("goroutineleak")
	if p == nil {
		return nil
	}
	// Count() is not meaningful for this profile: the leak detection runs
	// inside WriteTo, so always read the written text.
	var sb strings.Builder
	_ = p.WriteTo(&sb, 1)
	var out []Group
	for _, g := range ParseLeakProfile(sb.String()) {
		if _, ok := allowed(g.Stack, al); !ok {
			out = append(out, g)
		}
	}
	return out
}

// Find polls until the settle time has passed or both detectors are clean and
// returns what is left: the unallowlisted profile groups and, when useGoleak,
// goleak's report (empty when clean).
func Find(al []Entry, settle time.Duration, useGoleak bool) (groups []Group, goleakReport string) {
	deadline := time.Now().Add(settle)
	for {
		runtime.GC() // the profile needs a GC cycle to prove unreachability
		groups = FindLeaks(al)
		if len(groups) == 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(pollEvery)
	}
	if useGoleak {
		var opts []goleak.Option
		for _, e := range al {
			opts = append(opts, goleak.IgnoreAnyFunction(e.Substr))
		}
		if err := goleak.Find(opts...); err != nil {
			goleakReport = err.Error()
		}
	}
	return groups, goleakReport
}

func report(w io.Writer, pkg string, settle time.Duration, useGoleak bool) int {
	al, err := LoadAllowlist()
	if err != nil {
		_, _ = fmt.Fprintf(w, "leakcheck: %s: bad allowlist: %v\n", pkg, err)
		return 1
	}
	if pprof.Lookup("goroutineleak") == nil {
		_, _ = fmt.Fprintf(w, "leakcheck: %s: no goroutineleak profile in %s (needs Go 1.27 or GOEXPERIMENT=goroutineleakprofile); goleak only\n", pkg, runtime.Version())
	}
	groups, gl := Find(al, settle, useGoleak)
	total := 0
	for _, g := range groups {
		total += g.Count
	}
	_, _ = fmt.Fprintf(w, "leakcheck: %s: goroutineleak=%d goroutine(s) in %d stack(s); goleak=%s\n",
		pkg, total, len(groups), map[bool]string{true: "LEAK", false: "clean"}[gl != ""])
	sort.Slice(groups, func(i, j int) bool { return groups[i].Count > groups[j].Count })
	for _, g := range groups {
		_, _ = fmt.Fprintf(w, "leakcheck:   goroutineleak %d x\n%s", g.Count, indent(topFrames(g.Stack, 6)))
	}
	if gl != "" {
		_, _ = fmt.Fprintf(w, "leakcheck:   goleak:\n%s\n", indent(truncateLines(gl, 40)))
	}
	if total == 0 && gl == "" {
		return 0
	}
	n := len(groups)
	if gl != "" {
		n++
	}
	return n
}

func topFrames(stack string, n int) string {
	lines := strings.Split(strings.TrimRight(stack, "\n"), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n") + "\n"
}

func truncateLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = append(lines[:n], fmt.Sprintf("... %d more lines", len(lines)-n))
	}
	return strings.Join(lines, "\n")
}

func indent(s string) string {
	return "leakcheck:     " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\nleakcheck:     ") + "\n"
}
