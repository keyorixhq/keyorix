// Package retrofit holds the in-process half of the oracle-retrofit replay: a recorder
// that is injected into an existing harness package from outside (go test -overlay, see
// scripts/fuzz/oracle-retrofit.sh) and takes one snapshot per replay pass. It never
// changes what a harness does; it only watches goroutines, heap and the process log
// stream. The verdicts are computed by ./judge. Test tooling only: imported by no
// production package.
package retrofit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// EnvOut names the file the snapshots are appended to, one JSON object per line.
const EnvOut = "KX_RETROFIT_OUT"

// Snapshot is the state of the test process at the end of one replay pass.
type Snapshot struct {
	Pass       int            `json:"pass"`
	Heap       uint64         `json:"heap"`       // HeapAlloc after two collections
	Goroutines map[string]int `json:"goroutines"` // creation site -> live goroutines
	ErrN       int            `json:"err_n"`      // cumulative ERROR-level log lines
	ErrLines   []string       `json:"err_lines"`  // first lines, truncated; local files only
	PanicN     int            `json:"panic_n"`    // cumulative recovered-panic log lines
	PanicLines []string       `json:"panic_lines"`
}

const (
	maxKept = 25
	maxLine = 300
)

var (
	errRE   = regexp.MustCompile(`(?i)\blevel=error\b|"level"\s*:\s*"error"|\bERROR\b`)
	panicRE = regexp.MustCompile(`(?i)panic.{0,40}recover|recover.{0,40}panic`)

	mu         sync.Mutex
	installed  bool
	pass       int
	tee        *os.File
	errN, panN int
	errKept    []string
	panKept    []string
	marker     int
	seen       = make(chan int, 64)
	realStderr = os.Stderr
)

// Install redirects os.Stderr and the std log package through a pipe that is copied to the
// real stderr and scanned line by line. Idempotent. Loggers built before Install keep the
// real stderr and are not seen (documented limit).
func Install() {
	mu.Lock()
	defer mu.Unlock()
	if installed {
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		_, _ = fmt.Fprintf(realStderr, "retrofit: cannot install the log tee: %v\n", err)
		return
	}
	installed, tee = true, w
	os.Stderr = w
	log.SetOutput(w) // the std log package (and slog's default handler) bound the real stderr at init
	go scan(r, realStderr)
}

func scan(r io.Reader, out io.Writer) {
	br := bufio.NewReaderSize(r, 1<<16)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			observe(strings.TrimRight(line, "\n"), out)
		}
		if err != nil {
			return
		}
	}
}

func observe(line string, out io.Writer) {
	var n int
	if _, err := fmt.Sscanf(line, "\x00retrofit-marker-%d", &n); err == nil && strings.HasPrefix(line, "\x00retrofit-marker-") {
		seen <- n
		return
	}
	_, _ = io.WriteString(out, line+"\n")
	mu.Lock()
	defer mu.Unlock()
	if len(line) > maxLine {
		line = line[:maxLine]
	}
	if errRE.MatchString(line) {
		errN++
		if len(errKept) < maxKept {
			errKept = append(errKept, line)
		}
	}
	if panicRE.MatchString(line) {
		panN++
		if len(panKept) < maxKept {
			panKept = append(panKept, line)
		}
	}
}

// flush returns once every line written before the call has been scanned.
func flush() {
	mu.Lock()
	w := tee
	marker++
	n := marker
	mu.Unlock()
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "\x00retrofit-marker-%d\n", n)
	deadline := time.After(3 * time.Second)
	for {
		select {
		case got := <-seen:
			if got >= n {
				return
			}
		case <-deadline:
			return
		}
	}
}

// Capture settles the process (lets exiting goroutines finish, collects twice) and
// returns the snapshot of the pass that just ended.
func Capture() Snapshot {
	flush()
	var sites map[string]int
	last := -1
	for range 40 {
		runtime.GC()
		sites = goroutineSites()
		total := 0
		for _, c := range sites {
			total += c
		}
		if total == last {
			break
		}
		last = total
		time.Sleep(50 * time.Millisecond)
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	mu.Lock()
	defer mu.Unlock()
	pass++
	return Snapshot{Pass: pass, Heap: ms.HeapAlloc, Goroutines: sites,
		ErrN: errN, ErrLines: append([]string(nil), errKept...),
		PanicN: panN, PanicLines: append([]string(nil), panKept...)}
}

var createdRE = regexp.MustCompile(`(?m)^created by (\S+)`)

// goroutineSites counts live goroutines by creation site; goroutines with no creator
// (the main goroutine, runtime workers) are not counted. The recorder's own
// scanner is excluded.
func goroutineSites() map[string]int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	out := map[string]int{}
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		m := createdRE.FindStringSubmatch(g)
		if m == nil {
			continue // main, runtime and test-driver goroutines have no creator: not a leak site
		}
		site := m[1]
		if strings.Contains(site, "fuzzutil/retrofit.scan") {
			continue
		}
		out[site]++
	}
	return out
}

// Append writes one snapshot to the file named by EnvOut (no-op when unset).
func Append(s Snapshot) error {
	path := os.Getenv(EnvOut)
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 G703 -- path from the runner's own env var, never from fuzz input
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return json.NewEncoder(f).Encode(s)
}
