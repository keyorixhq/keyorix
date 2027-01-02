package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/config"
)

// OIDC-CA-BUNDLE-1 (ADR-075 Decision 1): the compose stack ships the identity-
// provider CA bundle as an opt-in pair, a commented read-only mount in
// docker-compose.yml and the commented identity_providers.ca_bundle_file in
// keyorix.docker.yaml. Both commented means the shipped stack is unchanged; this
// pins that the pair, once uncommented, agrees (the key names the mount target,
// the mount is read-only) and that the uncommented config parses into the key.
//
// What this does not cover: docker compose config and a real boot against an
// IdP behind a private CA (pending e2e VM, see the PR).
func TestComposeIdPCABundle_OptInPairAgrees(t *testing.T) {
	root := filepath.Join("..")
	compose, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	mount := regexp.MustCompile(`(?m)^\s*# - \./idp-ca-bundle\.pem:(\S+?)(:ro)?$`).FindStringSubmatch(string(compose))
	if mount == nil {
		t.Fatal("docker-compose.yml: the commented idp-ca-bundle.pem mount is missing")
	}
	if mount[2] != ":ro" {
		t.Fatalf("docker-compose.yml: the idp-ca-bundle.pem mount must be read-only, got %q", mount[0])
	}

	raw, err := os.ReadFile(filepath.Join(root, "keyorix.docker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var shipped config.Config
	if err := yaml.Unmarshal(raw, &shipped); err != nil {
		t.Fatal(err)
	}
	if shipped.IdentityProviders.CABundleFile != "" {
		t.Fatal("keyorix.docker.yaml: identity_providers.ca_bundle_file must ship commented out (the mount is opt-in)")
	}

	uncommented := strings.Replace(string(raw), "# identity_providers:\n#   ca_bundle_file:", "identity_providers:\n  ca_bundle_file:", 1)
	if uncommented == string(raw) {
		t.Fatal("keyorix.docker.yaml: the commented identity_providers.ca_bundle_file block is missing")
	}
	var opted config.Config
	if err := yaml.Unmarshal([]byte(uncommented), &opted); err != nil {
		t.Fatalf("keyorix.docker.yaml with the block uncommented does not parse: %v", err)
	}
	if got := opted.IdentityProviders.CABundleFile; got != mount[1] {
		t.Fatalf("identity_providers.ca_bundle_file = %q, but the compose mount target is %q", got, mount[1])
	}
}
