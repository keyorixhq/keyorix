package admin

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
)

// TestAdminTLSStatus prints the private CA block from the database alone (no
// keys, no lock): the fingerprint of the stored root, the names, the export
// location and the CLI line; --ca-pem prints exactly the stored root; with no
// CA it says so and fails.
func TestAdminTLSStatus(t *testing.T) {
	cfg := &config.Config{}
	cfg.Storage.Type = "sqlite"
	cfg.Storage.Database.Path = filepath.Join(t.TempDir(), "keyorix.db")
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Port: "8443"}
	cfg.Server.Certificates = config.CertificatesConfig{Source: config.CertSourcePrivateCA, Names: []string{"keyorix.lab.example", "10.20.0.5"}}

	run := func(caPEM bool) (string, error) {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		err := printTLSStatus(cmd, cfg, caPEM)
		return out.String(), err
	}

	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeGormDB(db)
	if _, err := run(false); err != errNoPrivateCA {
		t.Fatalf("no table: err = %v, want errNoPrivateCA", err)
	}
	if err := db.AutoMigrate(&models.TLSCA{}); err != nil {
		t.Fatal(err)
	}
	if _, err := run(false); err != errNoPrivateCA {
		t.Fatalf("no row: err = %v, want errNoPrivateCA", err)
	}

	ca, err := localca.CreateCA(localca.CAParams{Names: cfg.Server.Certificates.Names, Mode: localca.RootKeyDiscard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.TLSCA{
		ID: "active", RootCertDER: ca.RootCertDER, IssuerCertDER: ca.IssuerCertDER, IssuerKeyEnc: []byte("sealed"),
		Names: `["keyorix.lab.example","10.20.0.5"]`, RootKeyMode: "export", RootKeyExportPath: "/media/usb/keyorix-root.key",
		CreatedAudited: true, CreatedAt: time.Now(),
	}).Error; err != nil {
		t.Fatal(err)
	}

	out, err := run(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Keyorix private CA (names: keyorix.lab.example, 10.20.0.5)",
		"CA fingerprint  " + localca.Fingerprint(ca.RootCertDER),
		"exported, encrypted, to /media/usb/keyorix-root.key",
		"keyorix --ca-file ca.pem login --server https://keyorix.lab.example:8443",
		"admin tls status --ca-pem > ca.pem",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status output lacks %q:\n%s", want, out)
		}
	}

	out, err = run(true)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(out))
	if blk == nil || blk.Type != "CERTIFICATE" || !bytes.Equal(blk.Bytes, ca.RootCertDER) {
		t.Fatalf("--ca-pem is not the stored root certificate:\n%s", out)
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		t.Fatal(err)
	}
}
