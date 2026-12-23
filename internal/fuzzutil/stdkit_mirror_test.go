package fuzzutil

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The standard-library-only fuzz helpers are mirrored into the standalone
// module fuzzkit/stdkit (github.com/keyorixhq/keyorix/fuzzkit/stdkit), so a new
// project can take them without Keyorix's dependency graph. The sources here
// stay canonical; the copies are generated. The root module deliberately does
// NOT import stdkit: a `replace ./fuzzkit/stdkit` in the root go.mod breaks the
// Dockerfiles' `COPY go.mod go.sum` + `go mod download` layer and every module
// that replaces the root (cli/). See docs/fuzzing/kit/README.md.
//
// Regenerate after editing a mirrored source:
//
//	go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
var updateStdkit = flag.Bool("update-stdkit", false, "rewrite the generated copies under fuzzkit/stdkit")

const (
	mirrorRepoRoot = "../.."
	kxImport       = `"github.com/keyorixhq/keyorix/`
)

// stdkitMirror maps a canonical package directory (repo-relative) to its copy.
// A destination directory holds generated files only.
var stdkitMirror = []struct{ src, dst string }{
	{"internal/fuzzutil", "fuzzkit/stdkit/fuzzutil"},
	{"internal/fuzzutil/boundedwork", "fuzzkit/stdkit/boundedwork"},
	{"internal/fuzzutil/complexity", "fuzzkit/stdkit/complexity"},
	{"internal/fuzzutil/sinkspec", "fuzzkit/stdkit/sinkspec"},
	{"internal/fuzzutil/taint", "fuzzkit/stdkit/taint"},
	{"internal/testutil/schedfuzz", "fuzzkit/stdkit/schedfuzz"},
	{"internal/canary", "fuzzkit/stdkit/internal/canary"},
	{"internal/fuzzutil/canary", "fuzzkit/stdkit/canary"},
}

// stdkitMirrorSkip are source files that stay Keyorix-only: this test itself and
// a Keyorix CLI fuzz target (a func Fuzz in the copy would also be reported by
// the CI targets drift check) and the leakcheck TestMain, which imports a
// Keyorix test helper the standard-library-only copy must not depend on.
var stdkitMirrorSkip = []string{
	"internal/fuzzutil/stdkit_mirror_test.go",
	"internal/fuzzutil/leakcheck_main_test.go",
	"internal/fuzzutil/canary/cli_args_canary_fuzz_test.go",
}

// stdkitImportRewrite turns the in-repo imports between mirrored packages into
// module-local ones. Any other Keyorix import left in a copy fails the test.
var stdkitImportRewrite = strings.NewReplacer(
	`"github.com/keyorixhq/keyorix/internal/fuzzutil/canary"`, `"github.com/keyorixhq/keyorix/fuzzkit/stdkit/canary"`,
	`"github.com/keyorixhq/keyorix/internal/canary"`, `"github.com/keyorixhq/keyorix/fuzzkit/stdkit/internal/canary"`,
)

const stdkitHeaderFmt = "// Code generated from %s by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.\n" +
	"// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit\n" +
	"// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending\n\n"

func stdkitCopy(srcRel string, src []byte) []byte {
	header := strings.Replace(stdkitHeaderFmt, "%s", srcRel, 1)
	return append([]byte(header), stdkitImportRewrite.Replace(string(src))...)
}

func goFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read %s: %v", dir, err)
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestStdkitMirror(t *testing.T) {
	for _, m := range stdkitMirror {
		srcDir := filepath.Join(mirrorRepoRoot, m.src)
		dstDir := filepath.Join(mirrorRepoRoot, m.dst)
		want := map[string][]byte{}
		for _, name := range goFiles(t, srcDir) {
			rel := m.src + "/" + name
			if slices.Contains(stdkitMirrorSkip, rel) {
				continue
			}
			src, err := os.ReadFile(filepath.Join(srcDir, name))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			cp := stdkitCopy(rel, src)
			// Any quoted Keyorix path counts, not only import specs: a
			// symbol-path literal (internal/fuzzutil/hostile matches the stall
			// monitor's goroutine by "internal/fuzzutil.startStallMonitor.")
			// would silently change behaviour in the copy, where the symbol
			// lives under fuzzkit/stdkit.
			for line := range bytes.SplitSeq(cp, []byte("\n")) {
				if bytes.Contains(line, []byte(kxImport)) && !bytes.Contains(line, []byte(`"github.com/keyorixhq/keyorix/fuzzkit/stdkit`)) {
					t.Errorf("%s: Keyorix import that is not mirrored (stdkit must stay standard-library-only): %s", rel, bytes.TrimSpace(line))
				}
			}
			want[name] = cp
		}
		if len(want) == 0 {
			t.Errorf("%s: no Go files to mirror (moved or renamed? update stdkitMirror)", m.src)
			continue
		}
		have := goFiles(t, dstDir)
		if *updateStdkit {
			if err := os.MkdirAll(dstDir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range have {
				if _, ok := want[name]; !ok {
					t.Logf("remove stale %s/%s", m.dst, name)
					if err := os.Remove(filepath.Join(dstDir, name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			for name, b := range want {
				if err := os.WriteFile(filepath.Join(dstDir, name), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("wrote %d files to %s", len(want), m.dst)
			continue
		}
		for _, name := range have {
			if _, ok := want[name]; !ok {
				t.Errorf("%s/%s has no source in %s (stale copy)", m.dst, name, m.src)
			}
		}
		for name, b := range want {
			got, err := os.ReadFile(filepath.Join(dstDir, name))
			if err != nil {
				t.Errorf("%s/%s missing", m.dst, name)
				continue
			}
			if !bytes.Equal(got, b) {
				t.Errorf("%s/%s differs from %s/%s", m.dst, name, m.src, name)
			}
		}
	}
	if t.Failed() && !*updateStdkit {
		t.Log("regenerate: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit")
	}
}
