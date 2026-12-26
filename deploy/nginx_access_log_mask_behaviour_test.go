package deploy

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// D-W3 (a), runtime side of TestWebNginxConfAccessLogMasked /
// TestHelmWebNginxAccessLogMasked: a REAL nginx (the web image's pinned base, via
// docker, like the #3058 HSTS tests) with each shipped config, one request per sample,
// then the container's access log lines are checked for the bearer values. Skips when
// docker or the base image is unavailable.
//
// Only access log lines are asserted. nginx's error log (same container output) writes
// the raw request line into error-level entries, e.g. the 502 of an unreachable
// backend; masking cannot reach it (docs/operator/proxy-access-logs.md).

var accessLogLine = regexp.MustCompile(`(?m)^\S+ - \S+ \[[^\]]+\] "[A-Z]+ .*$`)

func requestSamples(t *testing.T, base string, prefix string) {
	t.Helper()
	for _, s := range logSamples {
		req, err := http.NewRequest(http.MethodGet, base+prefix+s.uri, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s.referer != "-" {
			req.Header.Set("Referer", s.referer)
		}
		resp, err := hstsClient.Do(req) //nolint:gosec // local test server
		if err != nil {
			t.Logf("%s: %v (the access line is still written)", s.name, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func assertContainerAccessLog(t *testing.T, name string) {
	t.Helper()
	out, err := exec.Command("docker", "logs", name).CombinedOutput() //nolint:gosec // test-controlled name
	if err != nil {
		t.Fatalf("docker logs: %v\n%s", err, out)
	}
	lines := accessLogLine.FindAllString(string(out), -1)
	if len(lines) < len(logSamples) {
		t.Fatalf("want >= %d access log lines, got %d:\n%s", len(logSamples), len(lines), out)
	}
	masked := 0
	for _, l := range lines {
		for _, secret := range sampleSecrets {
			if strings.Contains(l, secret) {
				t.Errorf("access log line carries a bearer value:\n%s", l)
			}
		}
		if strings.Contains(l, "[MASKED]") {
			masked++
		}
	}
	if masked == 0 {
		t.Errorf("no access log line shows [MASKED]; the masked format is not in use:\n%s", strings.Join(lines, "\n"))
	}
}

func TestWebNginxAccessLogMasked_RealNginx(t *testing.T) {
	needDocker(t)
	web, err := filepath.Abs(filepath.Join("..", "web"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("compose image", func(t *testing.T) {
		name := fmt.Sprintf("logmask-compose-%d", os.Getpid())
		base := runNginx(t,
			"--name", name,
			"-v", filepath.Join(web, "nginx.conf")+":/etc/nginx/nginx.conf:ro",
			"-v", filepath.Join(web, "keyorix-backend.conf")+":/etc/nginx/keyorix-backend.conf:ro",
			"-v", filepath.Join(web, "nginx-hsts.conf")+":/etc/nginx/keyorix/nginx-hsts.conf:ro",
			nginxImage)
		// /auth/... is proxied to the Docker-DNS backend, which does not exist here and
		// can stall past the client timeout (see TestWebNginxHSTS_ComposeImage). The
		// masking maps do not depend on the location, so the samples go under /x,
		// served by the SPA location, and still match every rule.
		requestSamples(t, base, "/x")
		assertContainerAccessLog(t, name)
	})

	t.Run("helm chart", func(t *testing.T) {
		if _, err := exec.LookPath("helm"); err != nil {
			t.Skip("helm not installed -- skipping chart web-config check")
		}
		conf := filepath.Join(t.TempDir(), "nginx.conf")
		if err := os.WriteFile(conf, []byte(helmWebNginxConf(t)), 0o644); err != nil { //nolint:gosec // read by the container
			t.Fatal(err)
		}
		name := fmt.Sprintf("logmask-helm-%d", os.Getpid())
		base := runNginx(t,
			"--name", name,
			"--add-host", "kx-keyorix-server:127.0.0.1", // literal proxy_pass host must resolve; nothing listens (502)
			"-v", conf+":/etc/nginx/nginx.conf:ro",
			"-v", writeTestCA(t)+":/etc/keyorix/tls/ca.crt:ro",
			nginxImage)
		requestSamples(t, base, "")
		assertContainerAccessLog(t, name)
	})
}
