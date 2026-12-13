package admin

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/crypto"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	tlsTestMaster   = "test-passphrase-1234"
	tlsTestRootPass = "correct horse battery staple 42"
)

// tlsInstall is an encrypted SQLite install whose private CA was created the
// way the server's first start creates it (privateca.Open, real DEK).
type tlsInstall struct {
	dir, dbPath, cfgPath, export, usb string
}

// nopCAAudit stands in for the server's audit adapter at the simulated first start.
type nopCAAudit struct{}

func (nopCAAudit) AuditTLSCACreated(context.Context, privateca.CACreated) error   { return nil }
func (nopCAAudit) AuditTLSLeafIssued(context.Context, privateca.LeafIssued) error { return nil }
func (nopCAAudit) AuditTLSLeafRenewalFailed(context.Context, string, string)      {}

func resetTLSFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		rotateCAConfirm, rotateCAActivate, rotateCACancel, rotateCANow, rotateCACompromised, rotateCALockOut = false, false, false, false, false, false
		rotateCAExportPath = ""
		reissueConfirm, reissueRootKey = false, ""
		namesConfirm, namesExportPath = false, ""
		migrateTo, migrateApply, migrateNames = "", false, nil
		migrateBYOCert, migrateBYOKey, migrateBYOBundle = "", "", ""
		migrateRootKey, migrateRootKeyExportPath = "", ""
		migrateACMEEmail, migrateACMEDirectory, migrateACMEEABKeyID, migrateACMEEABHMACKey = "", "", "", ""
		// Not config.IsAirgapProfile: the ACME tests must not depend on the
		// build tags (-tags noaws,noazure,nogcp makes it true). Tests of the
		// air-gapped refusal stand the profile in themselves.
		migrateAirgap = func() bool { return false }
		tlsPassphraseSource = crypto.PassphraseSource{}
		configPathFlag = ""
	}
	reset()
	t.Cleanup(reset)
}

func newTLSInstall(t *testing.T, names ...string) *tlsInstall {
	t.Helper()
	if len(names) == 0 {
		names = []string{"keyorix.lab.example", "10.20.0.5"}
	}
	nameYAML := ""
	for _, n := range names {
		nameYAML += fmt.Sprintf("      - %q\n", n)
	}
	in := newTLSBase(t, func(in *tlsInstall) string {
		in.export = filepath.Join(in.usb, "root.key")
		return "    source: private-ca\n    names:\n" + nameYAML + "    private_ca:\n      root_key_export_path: " + in.export + "\n"
	}, "    tls:\n      enabled: true\n")
	cfg, err := loadConfig()
	require.NoError(t, err)
	svc := encryption.NewService(&cfg.Storage.Encryption, in.dir)
	require.NoError(t, svc.Initialize(tlsTestMaster))
	defer svc.Shutdown()
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	_, err = privateca.Open(context.Background(), cfg, privateca.Deps{
		Store: &privateca.GormStore{DB: db, Cfg: cfg}, Sealer: privateca.ServiceSealer{Svc: svc},
		Audit: nopCAAudit{}, DataDirs: []string{in.dir},
	})
	require.NoError(t, err)
	return in
}

// newTLSBase is an encrypted SQLite install whose server.certificates block is
// what certBlock returns (indented under certificates:, "" for none) and whose
// server section gets extra lines (indented under server:).
func newTLSBase(t *testing.T, certBlock func(in *tlsInstall) string, serverExtra string) *tlsInstall {
	t.Helper()
	resetTLSFlags(t)
	require.NoError(t, i18n.InitializeForTesting())
	t.Setenv("KEYORIX_MASTER_PASSWORD", tlsTestMaster)
	t.Setenv(privateca.PassphraseEnv, tlsTestRootPass)
	in := &tlsInstall{dir: t.TempDir(), usb: t.TempDir()}
	chdirTest(t, in.dir)
	enc := &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
	require.NoError(t, encryption.NewService(enc, in.dir).Initialize(tlsTestMaster))
	in.dbPath = filepath.Join(in.dir, "secrets.db")
	in.cfgPath = filepath.Join(in.dir, "keyorix.yaml")
	certs := ""
	if b := certBlock(in); b != "" {
		certs = "  certificates:\n" + b
	}
	require.NoError(t, os.WriteFile(in.cfgPath, fmt.Appendf(nil, `storage:
  type: local
  database:
    path: %s
  encryption:
    enabled: true
    dek_path: dek.key
    salt_path: kek.salt
server:
  http:
    enabled: true
    port: "8443"
%s%s`, in.dbPath, serverExtra, certs), 0o600))
	configPathFlag = in.cfgPath
	cfg, err := loadConfig()
	require.NoError(t, err)
	_, err = createStorageClosedAtCleanup(t, cfg)
	require.NoError(t, err)
	return in
}

// cfgNames reads server.certificates.names from the config file on disk.
func (in *tlsInstall) cfgNames(t *testing.T) []string {
	t.Helper()
	cfg, err := config.Load(in.cfgPath)
	require.NoError(t, err)
	return cfg.Server.Certificates.Names
}

// rows returns the tls_ca rows by id.
func (in *tlsInstall) rows(t *testing.T) map[string]models.TLSCA {
	t.Helper()
	out := map[string]models.TLSCA{}
	withProbeDB(t, in.dbPath, func(db *gorm.DB) {
		var rs []models.TLSCA
		require.NoError(t, db.Find(&rs).Error)
		for _, r := range rs {
			out[r.ID] = r
		}
	})
	return out
}

func (in *tlsInstall) rootFP(t *testing.T, id string) string {
	t.Helper()
	r, ok := in.rows(t)[id]
	require.True(t, ok, "no tls_ca row %q", id)
	return localca.Fingerprint(r.RootCertDER)
}

// tlsEvents lists the tls.* audit event types in order.
func (in *tlsInstall) tlsEvents(t *testing.T) []string {
	t.Helper()
	var types []string
	withProbeDB(t, in.dbPath, func(db *gorm.DB) {
		require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type LIKE ?", "tls.%").Order("id").Pluck("event_type", &types).Error)
	})
	return types
}

// serverStart opens the CA the way the next server start does.
func (in *tlsInstall) serverStart(t *testing.T) (*privateca.Opened, error) {
	t.Helper()
	cfg, err := config.Load(in.cfgPath)
	require.NoError(t, err)
	svc := encryption.NewService(&cfg.Storage.Encryption, in.dir)
	require.NoError(t, svc.Initialize(tlsTestMaster))
	defer svc.Shutdown()
	db, err := storage.OpenGormDB(cfg)
	require.NoError(t, err)
	defer closeGormDB(db)
	return privateca.Open(context.Background(), cfg, privateca.Deps{
		Store: &privateca.GormStore{DB: db, Cfg: cfg}, Sealer: privateca.ServiceSealer{Svc: svc},
		Audit: nopCAAudit{}, DataDirs: []string{in.dir},
	})
}

// runTLS runs a tls subcommand's RunE with the flags already set, capturing
// both the command's writer and os.Stdout.
func runTLS(t *testing.T, run func(*cobra.Command, []string) error) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	stdout, err := captureStdout(t, func() error { return run(cmd, nil) })
	return stdout + buf.String(), err
}
