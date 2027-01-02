package config

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/secretenv"
)

// The owner half of the key-material rule behind EnforceSecretFilePermissions
// (#3393): a 0600 file owned by an account that is neither the running user nor
// root is refused. A test cannot chown to a third account, so the owner the
// file reports is injected through secretenv's own seam; the mode is a valid
// 0600 throughout, so only the owner can cause the refusal.
func TestEnforceSecretFilePermissions_OwnerRule(t *testing.T) {
	const processUID = 1001
	cases := []struct {
		name    string
		fileUID int
		refused bool
	}{
		{"own uid passes", processUID, false},
		{"root owner passes", 0, false},
		{"foreign uid refused", 4242, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeSecretFile(t, "x\n")
			require.NoError(t, os.Chmod(p, 0o600))
			t.Setenv("KEYORIX_DB_PASSWORD_FILE", p)
			t.Cleanup(secretenv.OverrideOwnershipForTest(tc.fileUID, processUID))

			_, err := strictCheck(validLocalConfig()).EnforceSecretFilePermissions()
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			msg := err.Error()
			assert.Contains(t, msg, "KEYORIX_DB_PASSWORD_FILE")
			assert.Contains(t, msg, "owned by uid 4242, which is neither the running user (uid 1001) nor root")
			assert.Contains(t, msg, "refused until the file is fixed")
		})
	}
}
