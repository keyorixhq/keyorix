package encryptionops

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// TestUpgradeAAD_DryRunListsPerTableCountsThenTheRunBindsAPIRows
// (KEY-HYGIENE-TAILS-1 item 3): `upgrade-aad --dry-run` prints one line per
// table with its rows and legacy (no-AAD) rows and writes nothing; the real run
// then binds the api_clients row, and a second dry run shows no legacy row.
func TestUpgradeAAD_DryRunListsPerTableCountsThenTheRunBindsAPIRows(t *testing.T) {
	chdirTemp(t)
	cfg, _, _ := rotateFixture(t)
	baseDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	db := migrateEncOpsTables(t, testDBFile)
	svc := encryption.NewService(&cfg.Storage.Encryption, baseDir)
	if err := svc.Initialize(testBaselinePassphrase); err != nil {
		t.Fatal(err)
	}
	// The shape `auth-encryption migrate` of v0.1.0-v0.91.0 wrote: no AAD.
	legacy, meta, err := svc.EncryptSecret([]byte("legacy-client-secret"))
	if err != nil {
		t.Fatal(err)
	}
	svc.Shutdown()
	if err := db.Create(&models.APIClient{Name: "legacy", ClientID: "c-legacy", ClientSecret: "h", EncryptedClientSecret: legacy, ClientSecretMetadata: meta}).Error; err != nil {
		t.Fatal(err)
	}
	closeTestDB(db)

	out, err := captureOutput(t, func() error { return PreviewUpgradeAADWithConfig(cfg, zeroPassSrc()) })
	if err != nil {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	for _, want := range []string{
		"api_tokens: 0 rows, 0 legacy (no AAD)",
		"api_clients: 1 rows, 1 legacy (no AAD)",
		"password_resets: 1 rows, 0 legacy (no AAD)",
		"mfa_secrets: 0 rows, 0 legacy (no AAD)",
		"dynamic_secret_configs: 0 rows",
		"dynamic_secret_leases: 0 rows",
		"no changes were made (1 legacy rows would be bound)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output lacks %q:\n%s", want, out)
		}
	}
	db = migrateEncOpsTables(t, testDBFile)
	var c models.APIClient
	if err := db.First(&c, "client_id = ?", "c-legacy").Error; err != nil {
		t.Fatal(err)
	}
	closeTestDB(db)
	if !bytes.Equal(c.EncryptedClientSecret, legacy) {
		t.Fatal("the dry run rewrote api_clients")
	}

	if out, err := captureOutput(t, func() error { return UpgradeAADWithConfig(cfg, zeroPassSrc()) }); err != nil {
		t.Fatalf("upgrade-aad: %v\n%s", err, out)
	}
	out, err = captureOutput(t, func() error { return PreviewUpgradeAADWithConfig(cfg, zeroPassSrc()) })
	if err != nil {
		t.Fatalf("second dry run: %v\n%s", err, out)
	}
	if !strings.Contains(out, "api_clients: 1 rows, 0 legacy (no AAD)") {
		t.Errorf("the api_clients row is still legacy after upgrade-aad:\n%s", out)
	}
}
