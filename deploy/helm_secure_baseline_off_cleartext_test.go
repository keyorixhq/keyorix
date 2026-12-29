package deploy

import (
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// TLS-HARNESS-TAILS-1 item 3 (ADR-126 2.7): a fresh install with secureBaseline.enabled=false
// renders the server listener on 0.0.0.0 without TLS, and the cleartext rule refuses that.
// The chart has no certificate-source value, so there is nothing a test (or an operator) can
// set to make the false case start; the decision is to keep the refusal and the secure
// default and to add no bypass value. This test pins both halves: the refusal for false, and
// the absence of any chart value that declares a certificate source.
//
// What it does not cover: that the pod really exits 78 on a cluster (the e2e VM), and the
// upgrade grace period (server/cleartext_rule_test.go). It applies the rule as a fresh install
// sees it, the same functions server/cleartext_rule.go calls.
func TestHelmSecureBaselineOffIsRefusedByTheCleartextRule(t *testing.T) {
	verdict := func(sets ...string) error {
		t.Helper()
		cfg, err := config.Load(renderHelmServerConfig(t, sets...))
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		if err := servercert.LoopbackNamesOnNetwork(cfg); err != nil {
			return err
		}
		return servercert.CleartextRuleError(servercert.CleartextOnNetwork(cfg))
	}

	if err := verdict("secureBaseline.enabled=true"); err != nil {
		t.Errorf("the default chart (secureBaseline.enabled=true) is refused by the cleartext rule: %v", err)
	}
	err := verdict("secureBaseline.enabled=false")
	if err == nil {
		t.Fatal("secureBaseline.enabled=false is no longer refused by the cleartext rule: the chart now renders a listener the rule lets through, so update values.yaml, the chart README and the docs/UPGRADING.md section \"Helm: secureBaseline.enabled=false is refused by a server image from v0.98.0\"")
	}
	if !strings.Contains(err.Error(), "serves cleartext") {
		t.Errorf("secureBaseline.enabled=false is refused for another reason than cleartext: %v", err)
	}

	// No bypass: no chart value names a certificate source, and the rendered config of the
	// refused case does not carry one either.
	var values map[string]any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "deploy/helm/keyorix/values.yaml")), &values); err != nil {
		t.Fatal(err)
	}
	if path := certSourceKey(values, ""); path != "" {
		t.Errorf("deploy/helm/keyorix/values.yaml has a certificate-source value (%s): the decision was not to add one (a way to start the chart without TLS); revisit it with the owner, then update this test", path)
	}
	if cfg := readRepoFile(t, "deploy/helm/keyorix/templates/server-config.yaml"); strings.Contains(cfg, "certificates:") {
		t.Error("the server ConfigMap template renders server.certificates: the decision was not to add a certificate-source value to the chart")
	}
}

// certSourceKey returns the path of the first key, at any depth, that is named like a
// certificate source ("certificates", "certSource", "certificateSource"), or "".
func certSourceKey(v any, path string) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	for k, child := range m {
		switch strings.ToLower(k) {
		case "certificates", "certsource", "certificatesource":
			return path + "." + k
		}
		if p := certSourceKey(child, path+"."+k); p != "" {
			return p
		}
	}
	return ""
}
