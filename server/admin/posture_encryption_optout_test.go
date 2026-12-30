package admin

// posture_encryption_optout_test.go -- PILOT-STARTUP-OPS-1 item 2: `admin validate
// --posture` worded "storage.encryption.insecure_disable_encryption_at_rest is in
// effect (true)" for a config that never sets that key, which the server refuses
// to start with. The line is derived from what is configured: "in effect" only
// when the opt-out is set; otherwise the deviation (still counted) says the key
// is not set.

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const postureEncryptionOffYAML = `
locale:
  language: en
  fallback_language: en
storage:
  type: local
  database:
    path: "{{DIR}}/posture.db"
  encryption:
    enabled: false
%s
security:
  allow_unsafe_file_permissions: false
  require_transport_tls: true
  require_mfa: true
`

func TestRunAdminValidatePosture_EncryptionOffWording(t *testing.T) {
	const key = "storage.encryption.insecure_disable_encryption_at_rest"
	for _, tc := range []struct {
		name      string
		optOut    string
		inEffect  bool
		wantWords string
	}{
		{"key unset", "", false, key + " is not set"},
		{"key false", "    insecure_disable_encryption_at_rest: false", false, key + " is not set"},
		{"key true", "    insecure_disable_encryption_at_rest: true", true, key + " is in effect (true)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, cfg := writePostureFixture(t, strings.Replace(postureEncryptionOffYAML, "%s\n", tc.optOut+"\n", 1), 0600)

			out, _ := captureStdout(t, func() error { return runAdminValidatePosture(cfg, cfgPath) })

			assert.Equal(t, tc.inEffect, strings.Contains(out, key+" is in effect"),
				"the in-effect wording must follow the configured value\n%s", out)
			require.Contains(t, deviationLines(out), tc.wantWords,
				"encryption off stays a counted deviation, worded from what is configured\n%s", out)
		})
	}
}
