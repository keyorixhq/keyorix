//go:build timingcheck

package timingcheck

import (
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// Opt-in entry point. Both the build tag `timingcheck` and TIMING_CHECK=1 are needed,
// so neither `go test ./...` nor CI ever runs a measurement. Parameters (env):
//
//	TIMING_CHECK=1          required
//	TIMING_N_INPROC         samples per class, in-process targets (default 1000000)
//	TIMING_N_HTTP           samples per class, HTTP targets (default 200000)
//	TIMING_N_PASSWORD       samples per class, bcrypt login target (default 20000)
//	TIMING_TARGETS          regexp over target names (default: all)
//	TIMING_OUT              JSON result path (default timing-result.json)
//	TIMING_WARMUP           discarded operations per class (default 2000)
//	TIMING_SEED             schedule seed, decimal (default: random, recorded)
func TestTimingCheck(t *testing.T) {
	if os.Getenv("TIMING_CHECK") != "1" {
		t.Skip("opt-in: set TIMING_CHECK=1 (and build with -tags timingcheck); see docs/fuzzing/timing-measurement.md")
	}
	if err := i18n.InitializeForTesting(); err != nil {
		t.Fatalf("i18n: %v", err)
	}
	// The router logs one line per request through the std logger, inside the timed
	// region; that I/O is noise (and megabytes of output). The harness's own progress
	// goes to os.Stderr directly, not through this logger.
	log.SetOutput(io.Discard)
	nIn := envInt(t, "TIMING_N_INPROC", 1_000_000)
	nHTTP := envInt(t, "TIMING_N_HTTP", 200_000)
	nPw := envInt(t, "TIMING_N_PASSWORD", 20_000)
	cfg := Config{Warmup: envInt(t, "TIMING_WARMUP", 2000)}
	if s := envInt(t, "TIMING_SEED", 0); s != 0 {
		cfg.Seed = [2]uint64{uint64(s), uint64(s) * 0x9e3779b97f4a7c15}
	}
	sel := regexp.MustCompile(os.Getenv("TIMING_TARGETS"))
	out := os.Getenv("TIMING_OUT")
	if out == "" {
		out = "timing-result.json"
	}

	controls := append(inprocControls(nIn), httpControls(nHTTP, t)...)
	all := []Target{recoveryTarget(nIn), manifestTarget(nIn), passwordTarget(t, nPw)}
	all = append(all, httpTargets(nHTTP, t)...)
	var targets []Target
	for _, tg := range all {
		if sel.MatchString(tg.Name) {
			targets = append(targets, tg)
		}
	}
	if len(targets) == 0 {
		t.Fatalf("TIMING_TARGETS=%q matches no target", os.Getenv("TIMING_TARGETS"))
	}

	params := map[string]any{
		"n_inproc": nIn, "n_http": nHTTP, "n_password": nPw, "warmup": cfg.Warmup,
		"targets_filter": os.Getenv("TIMING_TARGETS"), "t_strong": 10.0, "t_weak": 4.5,
	}
	r := Run(controls, targets, cfg, params, os.Stderr)
	r.Summary(os.Stderr)
	if err := r.WriteJSON(out); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
	t.Logf("wrote %s", out)
}

// envInt reads a decimal integer env value; an unparsable value is fatal, not silently
// replaced by the default (a bad TIMING_SEED would otherwise give an unreproducible run).
func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s=%q: not a decimal integer", name, v)
	}
	return n
}
