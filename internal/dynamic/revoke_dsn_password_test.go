package dynamic

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DSN-SAVE-TAILS-2 item 3: the revoke re-check looked for the text "compress=true"
// in the whole formatted DSN, password included, so a legacy stored mysql DSN whose
// password contains that text failed the revoke (CheckLocalFileOptions refused the
// password as an option) and the lease's database user stayed live. Only the
// structure of the DSN is examined now.
func TestParseMySQLRevokeDSN_PasswordTextIsNotAnOption(t *testing.T) {
	for _, tc := range []struct {
		name, dsn string
		removed   []string
	}{
		{"password", "u:xcompress=truex@tcp(h:3306)/db?parseTime=true", nil},
		{"password only text", "u:compress=true@tcp(h:3306)/db", nil},
		{"user", "compress=true:p@tcp(h:3306)/db", nil},
		{"database name", "u:p@tcp(h:3306)/compress=true", nil},
		{"password and real option", "u:xcompress=truex@tcp(h:3306)/db?compress=true", []string{"compress"}},
		{"password and allowAllFiles", "u:xcompress=truex@tcp(h:3306)/db?allowAllFiles=true", []string{"allowAllFiles"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, removed, err := parseMySQLRevokeDSN(tc.dsn)
			require.NoError(t, err)
			assert.True(t, slices.Equal(removed, tc.removed), "removed %v, want %v", removed, tc.removed)
			assert.False(t, cfg.AllowAllFiles)
			// The password survives: revoke must authenticate with it.
			if tc.name == "password" || tc.name == "password and real option" || tc.name == "password and allowAllFiles" {
				assert.True(t, cfg.Passwd == "xcompress=truex", "the password survives unchanged")
			}
		})
	}
}
