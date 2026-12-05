package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// The `environment:` setting is a deployment label shown in system info (and the
// value "development" also switches CORS to the localhost dev origins). Every
// shipped server config says "production": the same value `admin init` writes
// (configs/dev_template_test.go pins that). The demo stack runs `admin init
// --certificates private-ca` (scripts/demo/up.sh), so it gets that same value.
func environmentOf(t *testing.T, body []byte) string {
	t.Helper()
	var doc struct {
		Environment string `yaml:"environment"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Environment
}

func TestShippedComposeConfig_EnvironmentIsProduction(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "keyorix.docker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := environmentOf(t, body); got != "production" {
		t.Fatalf("keyorix.docker.yaml environment = %q, want production", got)
	}
}

func TestShippedHelmConfig_EnvironmentIsProduction(t *testing.T) {
	for _, sets := range [][]string{nil, {"secureBaseline.enabled=true"}} {
		path := renderHelmServerConfig(t, sets...)
		body, err := os.ReadFile(path) //nolint:gosec // test-created temp file
		if err != nil {
			t.Fatal(err)
		}
		if got := environmentOf(t, body); got != "production" {
			t.Fatalf("Helm server config (%v) environment = %q, want production", sets, got)
		}
	}
}

func TestDemoUp_ConfigComesFromAdminInit(t *testing.T) {
	// The demo config comes from `admin init --certificates private-ca` (DEMO-TLS-1: the
	// secure template, served over TLS; before it `admin init --dev`), so its environment
	// label is the template's "production" (pinned in configs/). up.sh never sets
	// environment: itself.
	body, err := os.ReadFile(filepath.Join("..", "scripts", "demo", "up.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "admin init --config keyorix.yaml --certificates private-ca") {
		t.Fatal("scripts/demo/up.sh no longer creates its config with `admin init --certificates private-ca`; give the demo config an explicit non-\"development\" environment")
	}
	if strings.Contains(string(body), "environment:") {
		t.Fatal("scripts/demo/up.sh writes an environment: line; the demo's environment must stay the init template's")
	}
}
