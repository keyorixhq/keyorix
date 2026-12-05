package docsdrift

import (
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
)

// TLS-HARNESS-TAILS-1 (ADR-126 2.7 leftovers): since the cleartext rule a server whose
// listener has no TLS on a non-loopback address refuses to start unless
// server.certificates.source says why (proxy, with the peers listed in
// server.http.trusted_proxies). The DAST stack and the memory-measurement harness were
// written before the rule and no CI job started them, so nobody noticed they now refuse.
// These tests are the CI job: no Docker, they read the files and ask the real config
// loader and the real rule (servercert) what the server would do.
//
// What they cover: every compose file under scripts/ that starts keyorix-server (the
// service builds server/Dockerfile or names a keyorix-server image or command), and the
// server configs the harnesses ship (the two named in harnessConfigs plus any other
// scripts/**/*.yaml that has a server: block, testdata excluded).
//
// What they do NOT cover: a config a script writes at run time (scripts/demo, owned by
// DEMO-LOCAL-2 / TLS-BOOTSTRAP-8), a harness that starts the server with command-line
// flags or environment overrides only, and whether the container really starts (that is
// the e2e VM: the rule is checked here, the run is not).

var startsKeyorixServer = regexp.MustCompile(`keyorix-server|server/Dockerfile`)

// cleartextVerdict loads a server config the way server/main.go does (Load, the blank
// storage.type default, Validate) and applies the ADR-126 2.7 refusals as written for a
// fresh install (no upgrade grace period). It returns the config for further checks.
func cleartextVerdict(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	if cfg.Storage.Type == "" {
		cfg.Storage.Type = "local"
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("Configuration is invalid: %w", err)
	}
	if err := servercert.LoopbackNamesOnNetwork(cfg); err != nil {
		return cfg, err
	}
	return cfg, servercert.CleartextRuleError(servercert.CleartextOnNetwork(cfg))
}

// composeProblems returns what is wrong with one compose file, one line per problem;
// none when it starts no keyorix-server or every one it starts passes the rule.
func composeProblems(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{err.Error()}
	}
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
		Networks map[string]struct {
			IPAM struct {
				Config []struct {
					Subnet string `yaml:"subnet"`
				} `yaml:"config"`
			} `yaml:"ipam"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return []string{"not a compose file: " + err.Error()}
	}
	var subnets []netip.Prefix
	for _, n := range doc.Networks {
		for _, c := range n.IPAM.Config {
			if p, err := netip.ParsePrefix(c.Subnet); err == nil {
				subnets = append(subnets, p)
			}
		}
	}
	var problems []string
	names := make([]string, 0, len(doc.Services))
	for n := range doc.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := doc.Services[name]
		raw, _ := yaml.Marshal(svc)
		if !startsKeyorixServer.Match(raw) {
			continue
		}
		for _, p := range serviceProblems(filepath.Dir(path), svc, subnets) {
			problems = append(problems, fmt.Sprintf("service %q: %s", name, p))
		}
	}
	return problems
}

func serviceProblems(dir string, svc map[string]any, subnets []netip.Prefix) []string {
	cfgPath := serviceConfigPath(dir, svc)
	if cfgPath == "" {
		return []string{"starts keyorix-server without a config this check can read: set KEYORIX_CONFIG_PATH and mount the file (a relative bind mount), so the rule can be verified"}
	}
	cfg, err := cleartextVerdict(cfgPath)
	if err != nil {
		return []string{fmt.Sprintf("its config %s would not start: %v", filepath.Base(cfgPath), err)}
	}
	if !cfg.Server.HTTP.Enabled && !cfg.Server.GRPC.Enabled {
		return nil
	}
	cleartext := (cfg.Server.HTTP.Enabled && !cfg.Server.HTTP.TLS.Enabled) || (cfg.Server.GRPC.Enabled && !cfg.Server.GRPC.TLS.Enabled)
	if !cleartext {
		return nil
	}
	// Cleartext, and the rule let it through: either every cleartext listener is bound to
	// loopback (unreachable from a published port, so nothing to add) or source is proxy.
	// A container's port is reached from a bridge, so the published port and the peer list
	// are what keep the cleartext off the network.
	var problems []string
	for _, port := range servicePorts(svc) {
		if !port.loopback {
			problems = append(problems, fmt.Sprintf("publishes %q on all interfaces while its listener serves cleartext: publish it as 127.0.0.1:<host port>:<container port>", port.spec))
		}
	}
	if cfg.Server.Certificates.Source != config.CertSourceProxy {
		return problems
	}
	trusted, err := config.ProxyPeerPrefixes(cfg.Server.HTTP.TrustedProxies)
	if err != nil {
		return append(problems, err.Error())
	}
	if len(subnets) == 0 {
		problems = append(problems, "its config answers cleartext only to server.http.trusted_proxies, but no network subnet is pinned (networks.default.ipam.config), so nothing says the peers (scanner containers, the published port's gateway) are inside it")
	}
	for _, s := range subnets {
		if !prefixCovered(trusted, s) {
			problems = append(problems, fmt.Sprintf("network subnet %s is not inside server.http.trusted_proxies of %s (%v): the server would disconnect its own scanners", s, filepath.Base(cfgPath), cfg.Server.HTTP.TrustedProxies))
		}
	}
	return problems
}

func prefixCovered(trusted []netip.Prefix, s netip.Prefix) bool {
	for _, tp := range trusted {
		if tp.Bits() <= s.Bits() && tp.Contains(s.Addr()) {
			return true
		}
	}
	return false
}

// serviceConfigPath resolves KEYORIX_CONFIG_PATH through the service's bind mounts to a
// host path, or "" when it cannot.
func serviceConfigPath(dir string, svc map[string]any) string {
	inContainer := ""
	switch env := svc["environment"].(type) {
	case map[string]any:
		if v, ok := env["KEYORIX_CONFIG_PATH"].(string); ok {
			inContainer = v
		}
	case []any:
		for _, e := range env {
			if s, ok := e.(string); ok && strings.HasPrefix(s, "KEYORIX_CONFIG_PATH=") {
				inContainer = strings.TrimPrefix(s, "KEYORIX_CONFIG_PATH=")
			}
		}
	}
	if inContainer == "" {
		return ""
	}
	vols, _ := svc["volumes"].([]any)
	for _, v := range vols {
		s, ok := v.(string)
		if !ok {
			continue
		}
		parts := strings.Split(s, ":")
		if len(parts) >= 2 && parts[1] == inContainer && (strings.HasPrefix(parts[0], "./") || !strings.HasPrefix(parts[0], "/")) {
			return filepath.Join(dir, parts[0])
		}
	}
	return ""
}

type publishedPort struct {
	spec     string
	loopback bool
}

// servicePorts reads the short ("127.0.0.1:8080:8080", "8080:8080", "8080") and long
// (host_ip, published, target) forms of a service's ports.
func servicePorts(svc map[string]any) []publishedPort {
	var out []publishedPort
	ports, _ := svc["ports"].([]any)
	for _, p := range ports {
		switch v := p.(type) {
		case map[string]any:
			ip, _ := v["host_ip"].(string)
			out = append(out, publishedPort{spec: fmt.Sprint(v), loopback: ip == "127.0.0.1" || ip == "::1"})
		default:
			s := fmt.Sprint(v)
			parts := strings.Split(s, ":")
			out = append(out, publishedPort{spec: s, loopback: len(parts) == 3 && (parts[0] == "127.0.0.1" || parts[0] == "[::1]")})
		}
	}
	return out
}

func composeFilesUnderScripts(t testing.TB, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(root, "scripts"), func(p string, d fs.DirEntry, err error) error {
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
		if yaml.Unmarshal(data, &top) == nil {
			if _, ok := top["services"].(map[string]any); ok {
				out = append(out, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking scripts/: %v", err)
	}
	sort.Strings(out)
	return out
}

func TestScriptsComposeFilesServeNoOpenCleartext(t *testing.T) {
	root := repoRoot(t)
	files := composeFilesUnderScripts(t, root)
	const dast = "scripts/dast/docker-compose.yml"
	var rels []string
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		rels = append(rels, filepath.ToSlash(rel))
		for _, p := range composeProblems(f) {
			t.Errorf("%s: %s", filepath.ToSlash(rel), p)
		}
	}
	if !slices.Contains(rels, dast) {
		t.Errorf("%s is not among the compose files found under scripts/ (%v): it moved; update this test", dast, rels)
	}
}

// TestHarnessCleartextCheckFailsOnTheOldShapes is the other half of the two tests above:
// the same functions on the shapes the harnesses had before this check existed (cleartext
// on 0.0.0.0, a port published on all interfaces, a subnet outside trusted_proxies), so a
// green run cannot mean the check never looks.
func TestHarnessCleartextCheckFailsOnTheOldShapes(t *testing.T) {
	const storage = "storage:\n  type: local\n  database:\n    path: data/k.db\n"
	const oldConfig = storage + "server:\n  http:\n    enabled: true\n    host: \"0.0.0.0\"\n    port: \"8080\"\n"
	const proxyConfig = storage + "server:\n  certificates:\n    source: proxy\n  http:\n    enabled: true\n    host: \"0.0.0.0\"\n    port: \"8080\"\n    trusted_proxies: [\"10.1.0.0/16\"]\n"
	compose := func(ports, subnet string) string {
		nets := ""
		if subnet != "" {
			nets = "networks:\n  default:\n    ipam:\n      config:\n        - subnet: " + subnet + "\n"
		}
		return "services:\n  keyorix:\n    build:\n      context: .\n      dockerfile: server/Dockerfile\n" +
			"    environment:\n      KEYORIX_CONFIG_PATH: /app/k.yaml\n    ports:\n      - \"" + ports + "\"\n" +
			"    volumes:\n      - ./k.yaml:/app/k.yaml:ro\n" + nets
	}
	cases := []struct {
		name, cfg, compose string
		wantProblem        string // substring; "" means the files must pass
	}{
		{"cleartext on 0.0.0.0, no source", oldConfig, compose("127.0.0.1:8080:8080", ""), "serves cleartext"},
		{"proxy, port on all interfaces", proxyConfig, compose("8080:8080", "10.1.2.0/24"), "publishes"},
		{"proxy, no pinned subnet", proxyConfig, compose("127.0.0.1:8080:8080", ""), "no network subnet is pinned"},
		{"proxy, subnet outside trusted_proxies", proxyConfig, compose("127.0.0.1:8080:8080", "10.2.0.0/24"), "is not inside server.http.trusted_proxies"},
		{"proxy, loopback publish, subnet inside", proxyConfig, compose("127.0.0.1:8080:8080", "10.1.2.0/24"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{"k.yaml": c.cfg, "docker-compose.yml": c.compose} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := strings.Join(composeProblems(filepath.Join(dir, "docker-compose.yml")), "\n")
			switch {
			case c.wantProblem == "" && got != "":
				t.Errorf("a compliant stack was refused: %s", got)
			case c.wantProblem != "" && !strings.Contains(got, c.wantProblem):
				t.Errorf("problems %q do not contain %q", got, c.wantProblem)
			}
		})
	}
}
