package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
)

// ADR-126 section 4 PR-3: a config file without server.certificates must load to
// exactly the effective server section it produced before the block existed. The
// golden files under testdata/certificates_absent/ were generated from the tree
// BEFORE ServerConfig gained the Certificates field (origin/main at the start of
// TLS-BOOTSTRAP-3), so a green run here is a before/after comparison, not a
// snapshot of the new code. Each golden holds the YAML of cfg.Server followed by the
// result of Validate, so a validation step that starts refusing (or accepting)
// an existing config shows up too.
//
// To regenerate after an intended change to ServerConfig that is NOT about
// certificates: KEYORIX_UPDATE_GOLDEN=1 go test ./internal/config -run
// TestCertificatesAbsent. Reviewers: a diff in these files is a behaviour change.
var certificatesAbsentConfigs = []struct{ name, path string }{
	{"dev", "../../configs/dev.yaml"},
	{"test", "../../configs/test.yaml"},
	{"production", "../../server/config/production.yaml"},
	{"web-enabled", "../../server/config/web-enabled.yaml"},
}

func effectiveServerSnapshot(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path) // Load's traversal guard refuses a relative path outside "."
	require.NoError(t, err)
	cfg, err := Load(abs)
	require.NoError(t, err, "%s must load", path)
	out, err := yaml.Marshal(cfg.Server)
	require.NoError(t, err)
	verdict := "validate: ok"
	if verr := cfg.Validate(); verr != nil {
		verdict = "validate: " + verr.Error()
	}
	return string(out) + "---\n" + verdict + "\n"
}

func TestCertificatesAbsent_EffectiveServerConfigUnchanged(t *testing.T) {
	for _, tc := range certificatesAbsentConfigs {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveServerSnapshot(t, tc.path)
			golden := filepath.Join("testdata", "certificates_absent", tc.name+".server.golden")
			if os.Getenv("KEYORIX_UPDATE_GOLDEN") == "1" {
				require.NoError(t, os.MkdirAll(filepath.Dir(golden), 0o755))
				require.NoError(t, os.WriteFile(golden, []byte(got), 0o644))
				return
			}
			want, err := os.ReadFile(golden)
			require.NoError(t, err, "missing golden %s", golden)
			require.Equal(t, string(want), got,
				"the effective server config of %s changed although it has no server.certificates block: "+
					"ADR-126 PR-3 is a no-behaviour-change PR", tc.path)
			require.False(t, strings.Contains(got, "certificates"),
				"an absent server.certificates block must not be written back into the effective config")
		})
	}
}
