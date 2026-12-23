// config_env_file_differential_test.go -- KPOSTURE-1 item 4: the environment
// form of a setting and its file form must produce the same effective
// configuration.
//
// The server has no general environment-override layer (see
// docs/fuzzing/config-posture.md), so "environment form" means the three
// places the environment really reaches the configuration: a fixed secret
// variable (X, or X_FILE), and ${VAR} interpolation in the two fields that
// support it. Each is compared with the same value written in the file.
//
// What it does NOT verify: precedence beyond "environment wins over a file
// literal" (asserted and recorded, not judged), secrets whose variable name is
// operator-chosen, and the process-level consumers of KEYORIX_MASTER_PASSWORD
// and KEYORIX_BOOTSTRAP_TOKEN (resolved outside this package).
package config

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

type envFilePair struct {
	env  string
	path []string // yaml path of the file form
	get  func(*Config) string
}

var envFilePairs = []envFilePair{
	{"KEYORIX_DB_PASSWORD", []string{"storage", "database", "password"}, func(c *Config) string { return c.Storage.Database.GetPassword() }},
	{"KEYORIX_SIEM_TOKEN", []string{"audit", "siem", "token"}, func(c *Config) string { return c.Audit.SIEM.GetToken() }},
	{"KEYORIX_SMTP_PASSWORD", []string{"credential_delivery", "smtp", "password"}, func(c *Config) string { return c.CredentialDelivery.SMTP.GetPassword() }},
	{"KEYORIX_EVIDENCE_WEBHOOK_TOKEN", []string{"evidence_delivery", "webhook", "token"}, func(c *Config) string { return c.EvidenceDelivery.Webhook.GetToken() }},
	{"KEYORIX_NOTIFY_SLACK_WEBHOOK", []string{"notifications", "slack", "webhook_url"}, func(c *Config) string { return c.Notifications.GetSlackWebhookURL() }},
	{"KEYORIX_NOTIFY_TEAMS_WEBHOOK", []string{"notifications", "teams", "webhook_url"}, func(c *Config) string { return c.Notifications.GetTeamsWebhookURL() }},
	{"KEYORIX_NOTIFY_SMTP_PASSWORD", []string{"notifications", "email", "password"}, func(c *Config) string { return c.Notifications.Email.GetPassword() }},
	{"KEYORIX_NOTIFY_WEBHOOK_TOKEN", []string{"notifications", "webhook", "token"}, func(c *Config) string { return c.Notifications.Webhook.GetToken() }},
	{"KEYORIX_NOTIFY_WEBHOOK_SIGNING_SECRET", []string{"notifications", "webhook", "signing_secret"}, func(c *Config) string { return c.Notifications.Webhook.GetSigningSecret() }},
	{"KEYORIX_SCIM_TOKEN", []string{"scim", "token"}, func(c *Config) string { return c.SCIM.GetToken() }},
}

// envOnlyFixedSecrets are SecretEnvVars entries with no file key in Config
// (differ: only the environment form exists).
var envOnlyFixedSecrets = map[string]string{
	"KEYORIX_API_KEY":         "client-side AuthConfig.GetAPIKey; ClientConfig is not a server config section",
	"KEYORIX_MASTER_PASSWORD": "resolved by internal/crypto.ResolvePassphrase; no file key by design",
	"KEYORIX_BOOTSTRAP_TOKEN": "resolved by server/main.go; no file key by design",
}

const diffSecret = "differential-secret-value-0123456789abcdef"

func baseTree() map[string]any {
	return map[string]any{
		"storage": map[string]any{"type": "local", "database": map[string]any{"path": "diff.db"}},
		"locale":  map[string]any{"language": "en", "fallback_language": "en"},
	}
}

// withPath returns the base configuration with val written at path.
func withPath(path []string, val any) string {
	tree := baseTree()
	m := tree
	for i, p := range path {
		if i == len(path)-1 {
			m[p] = val
			break
		}
		next, ok := m[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	out, err := yaml.Marshal(tree)
	if err != nil {
		panic(err)
	}
	return string(out)
}

// effective is what the comparison covers: the resolved secret, whether
// Validate accepted, and the set of insecure settings in effect.
type effective struct {
	value    string
	validate string
	relaxed  string
}

func loadEffective(t *testing.T, dir, yamlText string, p envFilePair) effective {
	t.Helper()
	path := filepath.Join(dir, "keyorix.yaml")
	if err := os.WriteFile(path, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		return effective{validate: "load: " + err.Error()}
	}
	e := effective{value: p.get(cfg), validate: "ok"}
	if err := cfg.Validate(); err != nil {
		e.validate = "validate: " + err.Error()
	}
	var r []string
	for _, s := range InsecureSettingsRegistry {
		if s.InEffect != nil && s.InEffect(cfg) {
			r = append(r, s.Name)
		}
	}
	sort.Strings(r)
	e.relaxed = strings.Join(r, ",")
	return e
}

func TestEnvFormEqualsFileForm_Secrets(t *testing.T) {
	var differs []string
	for _, p := range envFilePairs {
		t.Run(p.env, func(t *testing.T) {
			dir := t.TempDir()
			file := loadEffective(t, dir, withPath(p.path, diffSecret), p)

			t.Setenv(p.env, diffSecret)
			env := loadEffective(t, dir, withPath([]string{"locale", "language"}, "en"), p)

			secretFile := filepath.Join(dir, "secret")
			if err := os.WriteFile(secretFile, []byte(diffSecret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(p.env, "")
			if err := os.Unsetenv(p.env); err != nil {
				t.Fatal(err)
			}
			t.Setenv(p.env+"_FILE", secretFile)
			envFile := loadEffective(t, dir, withPath([]string{"locale", "language"}, "en"), p)

			for name, e := range map[string]effective{"env": env, "env_file": envFile} {
				if e != file {
					differs = append(differs, p.env+" ("+name+" vs file): "+diffEffective(file, e))
					t.Errorf("%s: %s form differs from file form: %s [file=%.120q got=%.120q]", p.env, name, diffEffective(file, e), file.validate, e.validate)
				}
			}

			// Precedence: with both set, the environment wins over a file literal.
			t.Setenv(p.env+"_FILE", "")
			if err := os.Unsetenv(p.env + "_FILE"); err != nil {
				t.Fatal(err)
			}
			t.Setenv(p.env, diffSecret)
			both := loadEffective(t, dir, withPath(p.path, "file-literal-loses"), p)
			if both.value != diffSecret {
				t.Errorf("%s: environment did not win over a file literal (value %q)", p.env, both.value)
			}
		})
	}
	if len(differs) > 0 {
		t.Logf("keys that differ:\n%s", strings.Join(differs, "\n"))
	}
}

func diffEffective(a, b effective) string {
	var parts []string
	if a.value != b.value {
		parts = append(parts, "resolved value")
	}
	if a.validate != b.validate {
		parts = append(parts, "validate outcome")
	}
	if a.relaxed != b.relaxed {
		parts = append(parts, "insecure settings in effect")
	}
	return strings.Join(parts, ", ")
}

// TestEnvFormPairsCoverSecretEnvVars: a fixed secret variable added to
// SecretEnvVars must be added to the pair table or classified env-only, so the
// differential cannot silently skip it.
func TestEnvFormPairsCoverSecretEnvVars(t *testing.T) {
	covered := map[string]bool{}
	for _, p := range envFilePairs {
		covered[p.env] = true
	}
	for k := range envOnlyFixedSecrets {
		covered[k] = true
	}
	for _, n := range SecretEnvVars {
		if !covered[n] {
			t.Errorf("%s is in SecretEnvVars but neither compared nor classified env-only", n)
		}
	}
}

// ${VAR} in the two interpolating fields must equal the literal.
func TestEnvInterpolationEqualsLiteral(t *testing.T) {
	dir := t.TempDir()
	load := func(origin string) *Config {
		path := filepath.Join(dir, "keyorix.yaml")
		y := withPath([]string{"server"}, map[string]any{"http": map[string]any{
			"enabled": true, "port": "8080", "domain": origin, "allowed_origins": []string{origin}}})
		if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	lit := load("https://app.example.com")
	t.Setenv("POSTURE_DIFF_ORIGIN", "https://app.example.com")
	env := load("${POSTURE_DIFF_ORIGIN}")
	if lit.Server.HTTP.Domain != env.Server.HTTP.Domain || lit.Server.HTTP.AllowedOrigins[0] != env.Server.HTTP.AllowedOrigins[0] {
		t.Fatalf("interpolated form differs from literal")
	}
	// A wildcard arriving through the environment must meet the same validation.
	t.Setenv("POSTURE_DIFF_ORIGIN", "*")
	wild := load("${POSTURE_DIFF_ORIGIN}")
	if err := wild.Validate(); err == nil {
		t.Fatalf("wildcard origin via ${VAR} accepted by Validate (file literal \"*\" is refused)")
	}
}
