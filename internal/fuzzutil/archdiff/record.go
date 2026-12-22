package archdiff

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Line is one digest record. It holds the target, the seed's SHA-256 (never the seed), the
// digest of the observable result and the context the run happened in.
type Line struct {
	Target    string
	Seed      string
	Digest    string
	GoVersion string
	GOARCH    string
	Commit    string
	GOOS      string
}

var (
	targetRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	hexRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// String renders the tab-separated file content: target, seed sha256, result digest, Go
// version, GOARCH, commit, GOOS.
func (l Line) String() string {
	return strings.Join([]string{l.Target, l.Seed, l.Digest, l.GoVersion, l.GOARCH, l.Commit, l.GOOS}, "\t") + "\n"
}

// ParseLine parses one record; GOOS is optional (older files).
func ParseLine(s string) (Line, error) {
	f := strings.Split(strings.TrimRight(s, "\n"), "\t")
	if len(f) != 6 && len(f) != 7 {
		return Line{}, fmt.Errorf("want 6 or 7 tab-separated fields, got %d", len(f))
	}
	l := Line{Target: f[0], Seed: f[1], Digest: f[2], GoVersion: f[3], GOARCH: f[4], Commit: f[5]}
	if len(f) == 7 {
		l.GOOS = f[6]
	}
	if !targetRE.MatchString(l.Target) {
		return Line{}, fmt.Errorf("bad target name")
	}
	if !hexRE.MatchString(l.Seed) {
		return Line{}, fmt.Errorf("seed is not a sha256")
	}
	if !hexRE.MatchString(l.Digest) {
		return Line{}, fmt.Errorf("digest is not 64 hex digits")
	}
	return l, nil
}

// WriteLine stores l as <dir>/<target>/<seed-sha256>.digest, replacing an older file.
func WriteLine(dir string, l Line) error {
	if !targetRE.MatchString(l.Target) || !hexRE.MatchString(l.Seed) {
		return fmt.Errorf("archdiff: refusing to write target %q seed %q", l.Target, l.Seed)
	}
	td := filepath.Join(dir, l.Target)
	if err := os.MkdirAll(td, 0o755); err != nil { // #nosec G301 -- committed digest directory, not secret material
		return err
	}
	tmp, err := os.CreateTemp(td, ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.WriteString(l.String()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(td, l.Seed+".digest"))
}

// Digests maps target -> seed sha256 -> record.
type Digests map[string]map[string]Line

// ReadDir loads every <target>/<seed>.digest under dir. A malformed file, or one whose
// content disagrees with its path, is an error: a comparison on partial data is worse than
// none.
func ReadDir(dir string) (Digests, error) {
	out := Digests{}
	targets, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		if !t.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(dir, t.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".digest") {
				continue
			}
			p := filepath.Join(dir, t.Name(), f.Name())
			b, err := os.ReadFile(p) // #nosec G304 -- the digest directory named on the command line
			if err != nil {
				return nil, err
			}
			l, err := ParseLine(string(b))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			if l.Target != t.Name() || l.Seed+".digest" != f.Name() {
				return nil, fmt.Errorf("%s: content names target %s seed %s", p, l.Target, l.Seed)
			}
			if out[l.Target] == nil {
				out[l.Target] = map[string]Line{}
			}
			out[l.Target][l.Seed] = l
		}
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
