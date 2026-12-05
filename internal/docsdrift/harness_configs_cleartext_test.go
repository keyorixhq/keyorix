package docsdrift

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// TLS-HARNESS-TAILS-1 item 2 (ADR-126 2.7): the server configs the harnesses ship under
// scripts/ (the DAST stack's keyorix-dast.yaml, the memory-measurement harness's
// keyorix.yaml, any other scripts/**/*.yaml with a server: block, testdata excluded) must
// load through the real config loader and pass the cleartext rule. cleartextVerdict and
// the limits of this check are in harness_cleartext_test.go.

// harnessConfigs must be found by the discovery below: if one moves or is renamed the
// test fails instead of silently covering nothing.
var harnessConfigs = []string{
	"scripts/dast/keyorix-dast.yaml",
	"scripts/memory-measurement/server-config.yaml",
}

// discoverServerConfigs lists scripts/**/*.yaml files whose top level has a server: key.
func discoverServerConfigs(t testing.TB, root string) []string {
	t.Helper()
	var out []string
	scripts := filepath.Join(root, "scripts")
	err := filepath.WalkDir(scripts, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(p); ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var top map[string]any
		if yaml.Unmarshal(data, &top) != nil {
			return nil // not a mapping (a list-shaped data file): not a server config
		}
		if _, ok := top["server"].(map[string]any); ok {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking scripts/: %v", err)
	}
	sort.Strings(out)
	return out
}

func TestHarnessConfigsPassTheCleartextRule(t *testing.T) {
	root := repoRoot(t)
	found := discoverServerConfigs(t, root)
	for _, want := range harnessConfigs {
		if !slices.Contains(found, want) {
			t.Errorf("%s is not among the server configs found under scripts/ (%v): it moved, or lost its server: block; update harnessConfigs", want, found)
		}
	}
	for _, rel := range found {
		t.Run(rel, func(t *testing.T) {
			if _, err := cleartextVerdict(filepath.Join(root, rel)); err != nil {
				t.Errorf("%s would not start (ADR-126 2.7, docs/UPGRADING.md 6zz): %v", rel, err)
			}
		})
	}
}

// TestMemoryMeasurementHarnessPublishesOnLoopback: the harness's config declares proxy
// mode, which answers cleartext to Docker's private networks, so the harness must publish
// the port on the host's loopback only and must read the config this file checks. It
// reads container_env.py as text: the one `docker run -p` in it, and the config path.
func TestMemoryMeasurementHarnessPublishesOnLoopback(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts/memory-measurement/container_env.py"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if !strings.Contains(text, `"-p", f"127.0.0.1:{host_port}:8080"`) {
		t.Error(`container_env.py no longer publishes the container port as "-p", f"127.0.0.1:{host_port}:8080": the memory-measurement config serves cleartext (ADR-126 2.7), so the port must stay on the host's loopback`)
	}
	if strings.Count(text, `"-p"`) != 1 {
		t.Error(`container_env.py has more than one "-p" publish: this check reads only the one it knows`)
	}
	if !strings.Contains(text, `"server-config.yaml"`) || strings.Contains(text, `_KEYORIX_YAML = """`) {
		t.Error("container_env.py must copy scripts/memory-measurement/server-config.yaml, not carry an inline config this check cannot load")
	}
}
