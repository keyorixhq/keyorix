package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// #2939/#2946: the server binds 127.0.0.1 unless server.http.host says
// otherwise. A config that is mounted into a container whose port is reached
// from outside it (published port, compose network) must therefore set the
// host explicitly, or the stack comes up unreachable. This family test covers
// every such checked-in config; add new container configs to the list.
func TestContainerConfigsBindAllInterfaces(t *testing.T) {
	root := filepath.Join("..")
	for _, rel := range []string{
		"keyorix.docker.yaml",            // docker-compose.yml backend, nginx reaches backend:8080
		"scripts/dast/keyorix-dast.yaml", // scripts/dast/docker-compose.yml, scanners reach keyorix:8080
	} {
		t.Run(rel, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, rel)) // #nosec G304 -- fixed repo-relative test fixtures
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Server struct {
					HTTP struct {
						Host string `yaml:"host"`
					} `yaml:"http"`
				} `yaml:"server"`
			}
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.Server.HTTP.Host != "0.0.0.0" {
				t.Fatalf("%s: server.http.host = %q; a containerised server reached from outside needs \"0.0.0.0\" (default is 127.0.0.1)", rel, cfg.Server.HTTP.Host)
			}
		})
	}
}

// The demo config comes from `admin init --certificates private-ca`, which binds
// 0.0.0.0 for the published port. A volume left over from an older (cleartext)
// demo keeps its old keyorix.yaml and would come up unreachable, so up.sh must
// grep the config for the TLS source and the host after the init step and abort.
func TestDemoUpScriptVerifiesHostInsert(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "scripts", "demo", "up.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	initAt := strings.Index(src, `admin init --config keyorix.yaml --certificates private-ca`)
	if initAt < 0 {
		t.Fatal("up.sh no longer creates the demo config with admin init --certificates private-ca; update this test with the new mechanism")
	}
	after := src[initAt:]
	checkAt := strings.Index(after, `grep -q "^    host: \"0.0.0.0\""`)
	if checkAt < 0 {
		t.Fatal("up.sh must grep for server.http.host 0.0.0.0 in the demo config after the init step")
	}
	exitAt := strings.Index(after[checkAt:], "exit 1")
	if exitAt < 0 {
		t.Fatal("up.sh must exit 1 when the demo config does not carry the host line")
	}
}
