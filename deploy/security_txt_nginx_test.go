package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// security.txt is published on keyorix.com, not served by the product
// (docs/security/security-txt.md). Both web nginx configs (the Docker image's
// web/nginx.conf and the Helm chart's rendered web ConfigMap) must answer a clean
// 404 for /.well-known/security.txt and /security.txt: not the SPA shell (200
// text/html) and not the dot-path 403, and without opening any other dot path.
//
// This is a text guard over the config, like internal/config's
// web_nginx_health_guard_test.go: it does not run nginx. nginx picks an
// exact-match `location =` over a regex location, which is why the 404 wins over
// the `location ~ /\.` deny; the real-container check is a curl against nginx
// built from the same file.

func assertNginxSecurityTxt404(t *testing.T, name, conf string) {
	t.Helper()
	for _, p := range []string{`/.well-known/security.txt`, `/security.txt`} {
		re := regexp.MustCompile(`(?m)^\s*location\s*=\s*` + regexp.QuoteMeta(p) + `\s*\{([^{}]*)\}`)
		m := re.FindStringSubmatch(conf)
		if m == nil {
			t.Errorf("%s: no exact-match `location = %s` block: the path falls to the SPA shell or the dot-path 403", name, p)
			continue
		}
		if !regexp.MustCompile(`(?m)^\s*return\s+404\b`).MatchString(m[1]) {
			t.Errorf("%s: `location = %s` does not `return 404`:\n%s", name, p, m[1])
		}
		if regexp.MustCompile(`(?m)^\s*(try_files|proxy_pass|alias|root)\b`).MatchString(m[1]) {
			t.Errorf("%s: `location = %s` serves or proxies content; it must only return 404:\n%s", name, p, m[1])
		}
	}

	// The dot-path deny stays, still a regex location, so every other dot path is
	// still refused. A wider exemption (a prefix or regex mentioning well-known)
	// would open more than the two paths.
	if !regexp.MustCompile(`(?m)^\s*location\s+~\s+/\\\.\s*\{[^{}]*deny all;`).MatchString(conf) {
		t.Errorf("%s: the `location ~ /\\.` deny-all block is gone: other dot paths are no longer refused", name)
	}
	for line := range strings.SplitSeq(conf, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "location") {
			continue
		}
		if strings.Contains(trimmed, "well-known") && !strings.Contains(trimmed, "= /.well-known/security.txt") {
			t.Errorf("%s: a location other than the exact security.txt one mentions .well-known: %s", name, trimmed)
		}
	}
}

func TestWebNginxConfSecurityTxtIs404(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "web", "nginx.conf")) // #nosec G304 -- fixed relative path to a repo file
	if err != nil {
		t.Fatal(err)
	}
	assertNginxSecurityTxt404(t, "web/nginx.conf", string(data))
}

func TestHelmWebNginxSecurityTxtIs404(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed -- skipping chart web-config check")
	}
	chart := filepath.Join("..", "deploy", "helm", "keyorix")
	out, err := exec.Command("helm", "template", "kx", chart, "-s", "templates/web-config.yaml", //nolint:gosec // fixed binary and chart path
		"--set", "web.enabled=true", "--set", "auth.masterPassword=x", "--set", "postgresql.auth.password=x").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	assertNginxSecurityTxt404(t, "helm web-config", string(out))
}
