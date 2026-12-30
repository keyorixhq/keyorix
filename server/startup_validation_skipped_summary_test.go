package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With storage.type postgres the startup validation never reaches the database,
// and the boot then fails with exit 75 on a wrong DSN. The success line must
// not claim the database was validated (PILOT-WALK-6 F10): it names the check
// it skipped instead.
func TestRunStartupValidation_PostgresSummaryDoesNotClaimDatabaseCheck(t *testing.T) {
	dir := t.TempDir()
	dek := filepath.Join(dir, "dek.key")
	salt := filepath.Join(dir, "kek.salt")
	if err := os.WriteFile(dek, make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(salt, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "keyorix.yaml")
	yaml := fmt.Sprintf(`
storage:
  type: postgres
  database:
    host: 127.0.0.1
    port: "1"
    name: keyorix
    user: keyorix
    ssl_mode: disable
  encryption:
    enabled: true
    dek_path: %q
    salt_path: %q
security:
  enable_file_permission_check: true
  allow_unsafe_file_permissions: false
`, dek, salt)
	if err := os.WriteFile(configPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadStartupTestConfig(t, configPath)

	var err error
	logged := captureLogs(func() { err = runStartupValidation(cfg) })
	if err != nil {
		t.Fatalf("a postgres config with good key files passes startup validation (the database is first reached later): %v", err)
	}
	if !strings.Contains(logged, "Database reachability check skipped") {
		t.Fatalf("test premise broken: the skip warning is not in the log: %q", logged)
	}
	for line := range strings.SplitSeq(logged, "\n") {
		if !strings.Contains(line, "Startup validation passed") {
			continue
		}
		if strings.Contains(line, "database)") || strings.Contains(line, ", database") {
			t.Errorf("the success line claims a database check that was skipped: %q", line)
		}
		if !strings.Contains(line, "skipped: database reachability") {
			t.Errorf("the success line must name the skipped check, got: %q", line)
		}
		if !strings.Contains(line, "exit 75") {
			t.Errorf("the success line must say what an unreachable database does at boot (exit 75), got: %q", line)
		}
	}
	if !strings.Contains(logged, "Startup validation passed") {
		t.Errorf("expected a success line, got: %q", logged)
	}
}
