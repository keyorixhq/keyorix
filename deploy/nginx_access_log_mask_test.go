package deploy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

// D-W3 (a): the web nginx access log never carries a bearer value from the URL: the
// setup-link token in the path (/auth/setup/<token>, old links) and the OIDC code and
// state query values. Both configs (web/nginx.conf for the Docker image, the Helm
// chart's rendered web ConfigMap) log $keyorix_log_uri / $keyorix_log_referer, which
// two `map`s derive from $request_uri / $http_referer.
//
// nginx is not run here. The test reads the maps out of the config text, applies them
// the way nginx does (regex rules in file order, first match wins, `~*` is
// case-insensitive, `$1` is the first capture) with Go's regexp, then expands the
// access_log format with sample request values and asserts the rendered line. The
// rules use only syntax that PCRE (nginx) and RE2 (Go) read the same way: classes,
// groups, greedy and lazy quantifiers, anchors; no lookaround or backreferences, which
// the test refuses. The real-nginx run of the same configs is
// TestWebNginxAccessLogMasked_RealNginx (needs docker).

const (
	sampleSetupToken = "kxsetup-SAMPLE-TOKEN-0123456789"
	sampleCode       = "SAMPLE-OIDC-CODE-abcdef"
	sampleState      = "SAMPLE-OIDC-STATE-987654"
)

var sampleSecrets = []string{sampleSetupToken, sampleCode, sampleState}

// testingTB is the part of *testing.T the checker uses, so
// TestAccessLogMaskChecker_CatchesWeakConfigs can run it against a recorder.
type testingTB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

type nginxMapRule struct {
	raw   string // the source pattern as written, without the ~ / ~* prefix
	re    *regexp.Regexp
	value string
}

type nginxMap struct {
	def   string
	rules []nginxMapRule
}

var nginxQuoted = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|(\S+)`)

// nginxTokens splits one directive body into nginx-style tokens (quoted or bare).
func nginxTokens(s string) []string {
	var out []string
	for _, m := range nginxQuoted.FindAllStringSubmatch(s, -1) {
		switch {
		case m[1] != "" || strings.HasPrefix(m[0], `"`):
			out = append(out, m[1])
		case m[2] != "" || strings.HasPrefix(m[0], `'`):
			out = append(out, m[2])
		default:
			out = append(out, m[3])
		}
	}
	return out
}

// nginxStatements splits a block body on `;` outside quotes.
func nginxStatements(body string) []string {
	var out []string
	start, inQ := 0, byte(0)
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case inQ != 0 && c == '\\':
			i++
		case inQ != 0 && c == inQ:
			inQ = 0
		case inQ == 0 && (c == '"' || c == '\''):
			inQ = c
		case inQ == 0 && c == ';':
			out = append(out, body[start:i])
			start = i + 1
		}
	}
	return append(out, body[start:])
}

// stripNginxComments removes `#` comments outside quotes, line by line.
func stripNginxComments(conf string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(conf, "\n") {
		inQ := byte(0)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if inQ != 0 {
				if c == '\\' {
					i++
				} else if c == inQ {
					inQ = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				inQ = c
			} else if c == '#' {
				line = line[:i]
				break
			}
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func parseNginxMap(t testingTB, name, conf, src, dst string) nginxMap {
	t.Helper()
	conf = stripNginxComments(conf)
	head := regexp.MustCompile(`(?m)^\s*map\s+` + regexp.QuoteMeta(src) + `\s+` + regexp.QuoteMeta(dst) + `\s*\{`)
	locs := head.FindAllStringIndex(conf, -1)
	if len(locs) != 1 {
		t.Fatalf("%s: want exactly one `map %s %s {`, found %d", name, src, dst, len(locs))
	}
	body := conf[locs[0][1]:]
	end := strings.Index(body, "}")
	if end < 0 {
		t.Fatalf("%s: map %s is not closed", name, dst)
	}
	var m nginxMap
	for _, stmt := range nginxStatements(body[:end]) {
		toks := nginxTokens(stmt)
		if len(toks) == 0 {
			continue
		}
		if len(toks) != 2 {
			t.Fatalf("%s: map %s: cannot read entry %q", name, dst, strings.TrimSpace(stmt))
		}
		key, val := toks[0], toks[1]
		switch {
		case key == "default":
			m.def = val
		case strings.HasPrefix(key, "~"):
			pat, flags := strings.TrimPrefix(key, "~"), ""
			if strings.HasPrefix(pat, "*") {
				pat, flags = pat[1:], "(?i)"
			}
			if regexp.MustCompile(`\(\?[=!<]|\\[1-9]`).MatchString(pat) {
				t.Fatalf("%s: map %s rule %q uses lookaround or a backreference: PCRE-only, this test cannot model it", name, dst, key)
			}
			re, err := regexp.Compile(flags + pat)
			if err != nil {
				t.Fatalf("%s: map %s rule %q: %v", name, dst, key, err)
			}
			m.rules = append(m.rules, nginxMapRule{raw: key, re: re, value: val})
		default:
			t.Fatalf("%s: map %s has a non-regex entry %q: only default and regex rules are expected", name, dst, key)
		}
	}
	return m
}

// apply evaluates the map for input the way nginx does. vars resolves $name values.
func (m nginxMap) apply(input string, vars map[string]string) string {
	for _, r := range m.rules {
		if sub := r.re.FindStringSubmatch(input); sub != nil {
			return regexp.MustCompile(`\$(\d)`).ReplaceAllStringFunc(r.value, func(s string) string {
				if i := int(s[1] - '0'); i < len(sub) {
					return sub[i]
				}
				return ""
			})
		}
	}
	return expandNginxVars(m.def, vars)
}

var nginxVarRe = regexp.MustCompile(`\$\{?([a-z_][a-z0-9_]*)\}?`)

func expandNginxVars(s string, vars map[string]string) string {
	return nginxVarRe.ReplaceAllStringFunc(s, func(v string) string {
		name := nginxVarRe.FindStringSubmatch(v)[1]
		if val, ok := vars[name]; ok {
			return val
		}
		return "<unset:" + name + ">"
	})
}

// accessLogFormat returns the format string of the one log_format every access_log uses.
func accessLogFormat(t testingTB, name, conf string) string {
	t.Helper()
	conf = stripNginxComments(conf)
	formats := map[string]string{}
	for _, m := range regexp.MustCompile(`(?s)\blog_format\s+([^;]*?);`).FindAllStringSubmatch(conf, -1) {
		toks := nginxTokens(m[1])
		if len(toks) < 2 {
			t.Fatalf("%s: cannot read log_format %q", name, m[0])
		}
		args := toks[1:]
		if strings.HasPrefix(args[0], "escape=") {
			args = args[1:]
		}
		formats[toks[0]] = strings.Join(args, "")
	}
	var used []string
	for _, m := range regexp.MustCompile(`(?m)^\s*access_log\s+([^;]*);`).FindAllStringSubmatch(conf, -1) {
		toks := nginxTokens(m[1])
		if toks[0] == "off" {
			continue
		}
		if len(toks) < 2 {
			t.Errorf("%s: `%s` has no format: nginx uses the built-in combined format, which logs the raw $request", name, strings.TrimSpace(m[0]))
			continue
		}
		used = append(used, toks[1])
	}
	used = slices.Compact(used)
	if len(used) != 1 {
		t.Fatalf("%s: want every access_log on one format, got %q", name, used)
	}
	f, ok := formats[used[0]]
	if !ok {
		t.Fatalf("%s: access_log uses format %q, which is not defined in the config", name, used[0])
	}
	return f
}

type logSample struct {
	name, uri, referer string
	wantURI, wantRef   string // expected masked values in the rendered line
}

var logSamples = []logSample{
	{"setup link (old, token in path)", "/auth/setup/" + sampleSetupToken, "-", "/auth/setup/[MASKED]", "-"},
	{"setup link with query", "/auth/setup/" + sampleSetupToken + "?utm=mail&code=" + sampleCode, "-", "/auth/setup/[MASKED]", "-"},
	{"setup link, doubled slashes", "//auth//setup//" + sampleSetupToken, "-", "//auth//setup//[MASKED]", "-"},
	{"setup link, upper case", "/AUTH/SETUP/" + sampleSetupToken, "-", "/AUTH/SETUP/[MASKED]", "-"},
	{"setup token hidden behind a later consume", "/auth/setup/" + sampleSetupToken + "/auth/setup/consume", "-", "/auth/setup/[MASKED]", "-"},
	{"setup consume (token in the body)", "/auth/setup/consume", "https://kx.example/auth/setup/" + sampleSetupToken, "/auth/setup/consume", "https://kx.example/auth/setup/[MASKED]"},
	{"setup describe (token in the body)", "/auth/setup/describe", "-", "/auth/setup/describe", "-"},
	{"setup token hidden behind a later describe", "/auth/setup/" + sampleSetupToken + "/auth/setup/describe", "-", "/auth/setup/[MASKED]", "-"},
	{"OIDC callback", "/auth/sso/okta/callback?code=" + sampleCode + "&state=" + sampleState, "https://idp.example/authorize?client_id=kx", "/auth/sso/okta/callback?[MASKED]", "https://idp.example/authorize?client_id=kx"},
	{"OIDC callback, state first", "/auth/sso/okta/callback?state=" + sampleState + "&code=" + sampleCode, "-", "/auth/sso/okta/callback?[MASKED]", "-"},
	{"OIDC callback, error and state only", "/auth/sso/okta/callback?error=access_denied&state=" + sampleState, "-", "/auth/sso/okta/callback?[MASKED]", "-"},
	{"SSO complete page, referer is the callback", "/auth/sso/complete", "https://kx.example/auth/sso/okta/callback?code=" + sampleCode + "&state=" + sampleState, "/auth/sso/complete", "https://kx.example/auth/sso/okta/callback?[MASKED]"},
	{"code on any other path", "/?code=" + sampleCode + "&state=" + sampleState, "-", "/?[MASKED]", "-"},
	{"duplicated code parameter", "/api/v1/x?page=1&code=a&code=" + sampleCode, "-", "/api/v1/x?[MASKED]", "-"},
	{"token-like parameter", "/api/v1/x?access_token=" + sampleSetupToken, "-", "/api/v1/x?[MASKED]", "-"},
	{"ordinary API call stays readable", "/api/v1/secrets?page=2&limit=50", "https://kx.example/secrets", "/api/v1/secrets?page=2&limit=50", "https://kx.example/secrets"},
	{"SPA asset stays readable", "/assets/index-abc123.js", "https://kx.example/", "/assets/index-abc123.js", "https://kx.example/"},
}

// forbiddenLogVars carry the raw URI, query, referer or credentials.
var forbiddenLogVars = []string{"request", "request_uri", "uri", "document_uri", "args", "query_string",
	"is_args", "http_referer", "request_body", "http_authorization", "http_cookie", "request_line"}

func assertAccessLogMasked(t testingTB, name, conf string) {
	t.Helper()
	uriMap := parseNginxMap(t, name, conf, "$request_uri", "$keyorix_log_uri")
	refMap := parseNginxMap(t, name, conf, "$http_referer", "$keyorix_log_referer")
	if uriMap.def != "$request_uri" || refMap.def != "$http_referer" {
		t.Errorf("%s: map defaults = %q / %q, want the unmasked source", name, uriMap.def, refMap.def)
	}
	if len(uriMap.rules) == 0 {
		t.Fatalf("%s: $keyorix_log_uri has no rules: nothing is masked", name)
	}
	if !slices.EqualFunc(uriMap.rules, refMap.rules, func(a, b nginxMapRule) bool { return a.raw == b.raw && a.value == b.value }) {
		t.Errorf("%s: the URI and Referer maps carry different rules", name)
	}

	format := accessLogFormat(t, name, conf)
	for _, m := range nginxVarRe.FindAllStringSubmatch(format, -1) {
		v := m[1]
		if slices.Contains(forbiddenLogVars, v) || strings.HasPrefix(v, "arg_") || strings.HasPrefix(v, "cookie_") {
			t.Errorf("%s: the access log format logs $%s, which carries unmasked request data", name, v)
		}
	}
	for _, v := range []string{"keyorix_log_uri", "keyorix_log_referer", "status", "remote_addr"} {
		if !strings.Contains(format, "$"+v) {
			t.Errorf("%s: the access log format does not log $%s", name, v)
		}
	}

	for _, s := range logSamples {
		vars := map[string]string{
			"remote_addr": "203.0.113.7", "remote_user": "-", "time_local": "26/Dec/2026:10:00:00 +0000",
			"request_method": "GET", "server_protocol": "HTTP/1.1", "status": "200", "body_bytes_sent": "512",
			"http_user_agent": "Mozilla/5.0", "http_x_forwarded_for": "198.51.100.9",
			"request_uri": s.uri, "http_referer": s.referer,
		}
		vars["keyorix_log_uri"] = uriMap.apply(s.uri, vars)
		vars["keyorix_log_referer"] = refMap.apply(s.referer, vars)
		line := expandNginxVars(format, vars)
		if strings.Contains(line, "<unset:") {
			t.Fatalf("%s: the log format uses a variable this test does not model: %s", name, line)
		}
		for _, secret := range sampleSecrets {
			if strings.Contains(line, secret) {
				t.Errorf("%s / %s: access log line carries a bearer value:\n%s", name, s.name, line)
			}
		}
		if want := `"GET ` + s.wantURI + ` HTTP/1.1"`; !strings.Contains(line, want) {
			t.Errorf("%s / %s: request field: want %s in\n%s", name, s.name, want, line)
		}
		if want := `"` + s.wantRef + `"`; !strings.Contains(line, want) {
			t.Errorf("%s / %s: referer field: want %s in\n%s", name, s.name, want, line)
		}
	}
}

func TestWebNginxConfAccessLogMasked(t *testing.T) {
	conf, err := os.ReadFile(filepath.Join("..", "web", "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	assertAccessLogMasked(t, "web/nginx.conf", string(conf))
}

func renderHelm(t *testing.T, template string, sets ...string) string {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed -- skipping chart render check")
	}
	chart := filepath.Join("..", "deploy", "helm", "keyorix")
	args := append([]string{"template", "kx", chart, "-s", template,
		"--set", "web.enabled=true", "--set", "auth.masterPassword=x", "--set", "postgresql.auth.password=x"}, sets...)
	out, err := exec.Command("helm", args...).CombinedOutput() //nolint:gosec // fixed binary, test-controlled args
	if err != nil {
		t.Fatalf("helm template %s: %v\n%s", template, err, out)
	}
	return string(out)
}

func helmWebNginxConf(t *testing.T, sets ...string) string {
	t.Helper()
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	out := renderHelm(t, "templates/web-config.yaml", sets...)
	if err := yaml.Unmarshal([]byte(out), &cm); err != nil || cm.Data["nginx.conf"] == "" {
		t.Fatalf("no nginx.conf in rendered ConfigMap (%v):\n%s", err, out)
	}
	return cm.Data["nginx.conf"]
}

func TestHelmWebNginxAccessLogMasked(t *testing.T) {
	for _, sets := range [][]string{nil, {"--set", "secureBaseline.enabled=false"}} {
		t.Run(fmt.Sprintf("sets=%v", sets), func(t *testing.T) {
			conf := helmWebNginxConf(t, sets...)
			assertAccessLogMasked(t, "helm web-config", conf)

			// Same rules as the Docker image's config: one policy for both serving modes.
			compose, err := os.ReadFile(filepath.Join("..", "web", "nginx.conf"))
			if err != nil {
				t.Fatal(err)
			}
			a := parseNginxMap(t, "helm", conf, "$request_uri", "$keyorix_log_uri")
			b := parseNginxMap(t, "web/nginx.conf", string(compose), "$request_uri", "$keyorix_log_uri")
			if !slices.EqualFunc(a.rules, b.rules, func(x, y nginxMapRule) bool { return x.raw == y.raw && x.value == y.value }) {
				t.Error("the chart's masking rules differ from web/nginx.conf's; keep keyorix.web.logMasking and web/nginx.conf in sync")
			}
			if accessLogFormat(t, "helm", conf) != accessLogFormat(t, "web/nginx.conf", string(compose)) {
				t.Error("the chart's access log format differs from web/nginx.conf's")
			}
		})
	}
}

// ingress-nginx's access log format is controller-wide (log-format-upstream) and logs
// the full request URI; per Ingress it can only be switched off. The chart does that
// by default (ingress.controllerAccessLog=false), keeps an operator's explicit choice,
// and adds nothing when the operator keeps the controller log on purpose.
func TestHelmIngressControllerAccessLogAnnotation(t *testing.T) {
	const key = "nginx.ingress.kubernetes.io/enable-access-log"
	cases := []struct {
		name string
		sets []string
		want string // "" = annotation absent
	}{
		{"default switches the controller log off", nil, "false"},
		{"controllerAccessLog=true leaves it alone", []string{"--set", "ingress.controllerAccessLog=true"}, ""},
		{"explicit annotation wins", []string{"--set-string", `ingress.annotations.nginx\.ingress\.kubernetes\.io/enable-access-log=true`}, "true"},
		{"other annotations kept", []string{"--set-string", "ingress.annotations.foo=bar"}, "false"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := renderHelm(t, "templates/ingress.yaml", append([]string{"--set", "ingress.enabled=true"}, c.sets...)...)
			var ing struct {
				Metadata struct {
					Annotations map[string]string `yaml:"annotations"`
				} `yaml:"metadata"`
			}
			if err := yaml.Unmarshal([]byte(out), &ing); err != nil {
				t.Fatalf("parse rendered Ingress: %v\n%s", err, out)
			}
			got, ok := ing.Metadata.Annotations[key]
			switch {
			case c.want == "" && ok:
				t.Errorf("%s = %q, want the annotation absent", key, got)
			case c.want != "" && got != c.want:
				t.Errorf("%s = %q (present=%v), want %q\n%s", key, got, ok, c.want, out)
			}
			if strings.Contains(c.name, "other") && ing.Metadata.Annotations["foo"] != "bar" {
				t.Errorf("operator annotation foo lost: %v", ing.Metadata.Annotations)
			}
		})
	}
}

// failRecorder collects the checker's failures; Fatalf ends the checker's goroutine
// like testing.T does.
type failRecorder struct{ msgs []string }

func (r *failRecorder) Helper() {}
func (r *failRecorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
func (r *failRecorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

func runChecker(conf string) []string {
	r := &failRecorder{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		assertAccessLogMasked(r, "weak", conf)
	}()
	<-done
	return r.msgs
}

// The checker must fail on the configs it exists to refuse, not only pass on the
// shipped one: the pre-D-W3 format, a greedy setup rule (masks only the LAST
// /auth/setup/ and logs the token before it), a consume exemption that is not
// anchored (lets "/auth/setup/<token>/auth/setup/consume" through), the same for the
// describe exemption, and a map that is defined but not used by the log format.
func TestAccessLogMaskChecker_CatchesWeakConfigs(t *testing.T) {
	shipped, err := os.ReadFile(filepath.Join("..", "web", "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(shipped)
	if msgs := runChecker(good); len(msgs) != 0 {
		t.Fatalf("checker fails the shipped config: %q", msgs)
	}
	mutate := func(old, repl string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("mutation anchor %q not in web/nginx.conf", old)
		}
		return strings.ReplaceAll(good, old, repl)
	}
	cases := []struct {
		name, conf, wantMsg string
	}{
		{"raw $request in the format", mutate(`"$request_method $keyorix_log_uri $server_protocol"`, `"$request"`), "logs $request"},
		{"greedy setup rule", mutate(`"~*^([^?]*?/auth/+setup/+)"`, `"~*^([^?]*/auth/+setup/+)"`), "carries a bearer value"},
		{"unanchored consume rule", mutate(`"~*^((https?://[^/?]*)?/+auth/+setup/+consume/*)$"`, `"~*^([^?]*/auth/+setup/+consume/*)$"`), "carries a bearer value"},
		{"unanchored describe rule", mutate(`"~*^((https?://[^/?]*)?/+auth/+setup/+describe/*)$"`, `"~*^([^?]*/auth/+setup/+describe/*)$"`), "carries a bearer value"},
		{"no code/state rule", mutate(`(code|state|[a-z_]*token)=`, `(nothing)=`), "carries a bearer value"},
		{"map not used by the format", mutate(`"$request_method $keyorix_log_uri $server_protocol"`, `"$request_method $request_uri $server_protocol"`), "logs $request_uri"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msgs := runChecker(c.conf)
			if !slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, c.wantMsg) }) {
				t.Errorf("checker did not report %q for the weak config; got %q", c.wantMsg, msgs)
			}
		})
	}
}
