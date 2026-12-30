package startup

import (
	"os"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each storage.type branch that skips the reachability check records it, so no
// summary reports the database as validated (PILOT-WALK-6 F10).
func TestValidateDatabase_SkippedBranchesRecordTheSkip(t *testing.T) {
	cases := map[string]func(*config.Config){
		"remote":     func(c *config.Config) { c.Storage.Type = "remote" },
		"postgres":   func(c *config.Config) { c.Storage.Type = "postgres" },
		"postgresql": func(c *config.Config) { c.Storage.Type = "postgresql" },
		"in-memory": func(c *config.Config) {
			c.Storage.Type = "local"
			c.Storage.Database.Path = ":memory:"
		},
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{}
			set(cfg)
			result := &ValidationResult{}
			require.NoError(t, validateDatabase(cfg, result))
			require.Len(t, result.Skipped, 1)
			assert.Equal(t, checkDatabaseReachability, result.Skipped[0].Check)
			assert.NotEmpty(t, result.Skipped[0].Reason)
		})
	}
}

// A local database file that exists is really checked: nothing is skipped.
func TestValidateDatabase_LocalFileIsNotSkipped(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = t.TempDir() + "/keyorix.db"
	require.NoError(t, os.WriteFile(cfg.Storage.Database.Path, []byte("x"), 0o600))
	result := &ValidationResult{}
	require.NoError(t, validateDatabase(cfg, result))
	assert.Empty(t, result.Skipped)
}

func TestPassSummary_NamesOnlyTheChecksThatRan(t *testing.T) {
	all := &ValidationResult{PermissionsChecked: true, EncryptionChecked: true, DatabaseChecked: true}
	assert.Equal(t, "Startup validation passed (config, file permissions, encryption keys, database).", all.PassSummary())

	skipped := &ValidationResult{
		PermissionsChecked: true, EncryptionChecked: true, DatabaseChecked: true,
		Skipped: []SkippedCheck{{checkDatabaseReachability, "storage.type is postgres"}},
	}
	got := skipped.PassSummary()
	assert.Contains(t, got, "(config, file permissions, encryption keys).")
	assert.Contains(t, got, "skipped: database reachability (storage.type is postgres)")
	assert.NotContains(t, got, "database)")
}

// `admin validate` shows a skipped database as SKIPPED, not PASS, and does not
// end with the unqualified "All validations passed!".
func TestPrintValidationResult_SkippedDatabaseIsNotAPass(t *testing.T) {
	result := &ValidationResult{
		ConfigValid: true, PermissionsOK: true, EncryptionOK: true, DatabaseOK: true,
		DatabaseChecked: true,
		Skipped:         []SkippedCheck{{checkDatabaseReachability, "storage.type is postgres"}},
	}
	out := captureStdout(t, func() { PrintValidationResult(result) })
	assert.Contains(t, out, "Database     : SKIPPED")
	assert.Contains(t, out, "All validations that ran passed (skipped: database reachability)")
	assert.NotContains(t, out, "All validations passed!")
}
