package admin

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// An unreachable database is a DSN or network problem: --force would not help,
// so the refusal names the next step instead of offering it (PILOT-WALK-6 F9).
// --force stays in the "server appears to be running" and lock-file messages.
func TestAcquireDatabaseLock_UnreachableDatabaseDoesNotOfferForce(t *testing.T) {
	forceFlag = false
	cfg := &config.Config{
		Storage: config.StorageConfig{
			Type: "postgres",
			Database: config.DatabaseConfig{
				Host: "127.0.0.1", Port: "1", Name: "nonexistent", User: "nouser", SSLMode: "disable",
			},
		},
	}
	_, err := acquireDatabaseLock(cfg)
	if err == nil {
		t.Fatal("expected acquireDatabaseLock to fail against an unreachable Postgres host")
	}
	msg := err.Error()
	if !strings.Contains(msg, "cannot connect to the database to check for a running server") {
		t.Fatalf("expected the connect-failure message, got: %v", err)
	}
	if strings.Contains(msg, "--force") {
		t.Errorf("unreachable-database message must not offer --force, got: %v", err)
	}
	if !strings.Contains(msg, "storage.database") {
		t.Errorf("unreachable-database message must name the next step (check storage.database), got: %v", err)
	}
}
