package archdiff

import (
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
)

// Probe replays one seed against one function (or a few that belong together) and records
// what a caller could observe: return values, error values, rendered output. A probe never
// records time, process ids, random output, host paths or operating-system error text;
// see the masks section of docs/fuzzing/arch-diff.md.
type Probe struct {
	// Target is the stable name used as the digest directory: letters, digits, '.', '_', '-'.
	Target string
	// Corpora are repository-relative directories of committed corpus entries replayed as
	// seeds. The built-in seeds are always replayed in addition.
	Corpora []string
	Run     func(s *Seed, o *Observer)
}

// Context describes the machine a run happened on.
type Context struct {
	GoVersion string
	GOOS      string
	GOARCH    string
	Commit    string
}

// CurrentContext fills the runtime fields; commit comes from the caller (the build info of
// a `go run` binary has no revision).
func CurrentContext(commit string) Context {
	if commit == "" {
		commit = "unknown"
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					commit = s.Value
				}
			}
		}
	}
	return Context{GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Commit: commit}
}

// Summary counts what a run wrote.
type Summary struct {
	Targets int
	Seeds   int
	Panics  int
	Skipped []string // corpus files that did not parse, "target: file: reason"
}

// Digest replays every probe over its seeds and writes one record per (target, seed) under
// out. repoRoot resolves the probes' corpus directories. A missing corpus directory is an
// error, not a skip: a renamed target would otherwise drop out of the comparison silently.
func Digest(probes []Probe, repoRoot, out string, ctx Context, log io.Writer) (Summary, error) {
	var sum Summary
	for _, p := range probes {
		var seeds []*Seed
		for _, c := range p.Corpora {
			cs, skipped, err := LoadCorpusDir(filepath.Join(repoRoot, filepath.FromSlash(c)))
			if err != nil {
				return sum, fmt.Errorf("target %s: corpus %s: %w", p.Target, c, err)
			}
			for _, s := range skipped {
				sum.Skipped = append(sum.Skipped, p.Target+": "+s)
			}
			seeds = append(seeds, cs...)
		}
		seeds = Dedupe(append(seeds, Builtin()...))
		sum.Targets++
		panics := 0
		for _, s := range seeds {
			d, panicked := runOne(p, s)
			if panicked {
				panics++
			}
			err := WriteLine(out, Line{
				Target: p.Target, Seed: s.ID, Digest: d,
				GoVersion: ctx.GoVersion, GOARCH: ctx.GOARCH, Commit: ctx.Commit, GOOS: ctx.GOOS,
			})
			if err != nil {
				return sum, err
			}
			sum.Seeds++
		}
		sum.Panics += panics
		_, _ = fmt.Fprintf(log, "archdiff: %-44s seeds=%d panicked=%d\n", p.Target, len(seeds), panics)
	}
	return sum, nil
}

// runOne runs a probe on one seed; a panic becomes part of the observation (its type only).
func runOne(p Probe, s *Seed) (digest string, panicked bool) {
	o := NewObserver()
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				o.Panic(r)
			}
		}()
		p.Run(s, o)
	}()
	return o.Sum(), panicked
}

// Select returns the probes whose target contains substr (all of them when substr is empty).
func Select(probes []Probe, substr string) []Probe {
	if substr == "" {
		return probes
	}
	var out []Probe
	for _, p := range probes {
		if strings.Contains(p.Target, substr) {
			out = append(out, p)
		}
	}
	return out
}
