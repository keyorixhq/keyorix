package admin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func legacyInstall(t *testing.T, serverExtra string) *tlsInstall {
	return newTLSBase(t, func(*tlsInstall) string { return "" }, serverExtra)
}

// TestAdminTLSMigrate_DryRunWritesNothing: without --apply the plan is printed
// and nothing is opened, locked, written or audited (it works even without the
// master passphrase).
func TestAdminTLSMigrate_DryRunWritesNothing(t *testing.T) {
	in := legacyInstall(t, "")
	before, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	t.Setenv("KEYORIX_MASTER_PASSWORD", "")
	migrateTo, migrateNames = "private-ca", []string{"keyorix.lab.example", "10.20.0.5"}
	migrateRootKeyExportPath = filepath.Join(in.usb, "root.key")
	out, err := runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	require.Contains(t, out, "legacy (not declared) -> private-ca")
	require.Contains(t, out, "server.http.tls.enabled")
	require.Contains(t, out, "keyorix login --server https://keyorix.lab.example:8443 --ca-fingerprint")
	require.Contains(t, out, "the next start creates the private CA")
	require.Contains(t, out, "Dry run: nothing was written")
	after, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Empty(t, in.tlsEvents(t))
}

// TestAdminTLSMigrate_RefusalRules: the plan is refused, in a dry run already,
// where the next start would refuse it (#5078): proxy without
// trusted_proxies, cleartext on a network address outside proxy, a network
// bind with only loopback names; and acme, which this build does not serve.
func TestAdminTLSMigrate_RefusalRules(t *testing.T) {
	cases := []struct {
		name, serverExtra, to string
		names                 []string
		want                  string
	}{
		{"proxy without trusted_proxies", "", "proxy", []string{"keyorix.lab.example"}, "trusted_proxies is empty"},
		{"cleartext on 0.0.0.0 under byo", "    host: 0.0.0.0\n", "byo", []string{"keyorix.lab.example"}, "serves cleartext"},
		{"loopback names on 0.0.0.0", "    host: 0.0.0.0\n", "private-ca", []string{"localhost"}, "lists only localhost"},
		{"acme", "", "acme", []string{"keyorix.example.com"}, "does not serve source acme"},
		{"no --to", "", "", nil, "--to is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := legacyInstall(t, c.serverExtra)
			migrateTo, migrateNames = c.to, c.names
			if c.to == "private-ca" {
				migrateRootKeyExportPath = filepath.Join(in.usb, "root.key")
			}
			if c.to == "byo" {
				migrateBYOCert, migrateBYOKey, migrateBYOBundle = writeBYOPair(t, in.dir, c.names...)
			}
			for _, apply := range []bool{false, true} {
				migrateApply = apply
				_, err := runTLS(t, runAdminTLSMigrate)
				require.Error(t, err)
				require.Contains(t, err.Error(), "nothing was changed")
				require.Contains(t, err.Error(), c.want)
			}
			require.Empty(t, in.tlsEvents(t))
		})
	}
}

// TestAdminTLSMigrate_ApplyIsSteppedUpAuditedAndStartable: --apply is refused
// for the wrong operator and during an audit outage with the config unchanged;
// otherwise it writes the block (and tls.enabled), records tls.source_changed,
// and the next start creates the private CA for the names.
func TestAdminTLSMigrate_ApplyIsSteppedUpAuditedAndStartable(t *testing.T) {
	in := legacyInstall(t, "")
	before, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	migrateTo, migrateApply, migrateNames = "private-ca", true, []string{"keyorix.lab.example", "10.20.0.5"}
	migrateRootKeyExportPath = filepath.Join(in.usb, "root.key")

	t.Setenv("KEYORIX_MASTER_PASSWORD", "not-the-master-passphrase")
	_, err = runTLS(t, runAdminTLSMigrate)
	require.ErrorContains(t, err, "could not be unlocked")
	t.Setenv("KEYORIX_MASTER_PASSWORD", tlsTestMaster)

	withProbeDB(t, in.dbPath, func(db *gorm.DB) { setAuditOutage(t, db, "") })
	_, err = runTLS(t, runAdminTLSMigrate)
	require.ErrorIs(t, err, errAuditBeforeAction)
	after, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, before, after, "a refused migrate rewrote the config")
	withProbeDB(t, in.dbPath, func(db *gorm.DB) { require.NoError(t, db.Exec("DROP TRIGGER "+auditOutageTrigger).Error) }) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- auditOutageTrigger is a test constant

	out, err := runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	require.Equal(t, []string{eventTLSSourceChanged}, in.tlsEvents(t))
	cfg, err := config.Load(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, config.CertSourcePrivateCA, cfg.Server.Certificates.Source)
	require.Equal(t, []string{"keyorix.lab.example", "10.20.0.5"}, cfg.Server.Certificates.Names)
	require.True(t, cfg.Server.HTTP.TLS.Enabled)
	require.Equal(t, migrateRootKeyExportPath, cfg.Server.Certificates.PrivateCA.RootKeyExportPath)
	require.NoError(t, cfg.Validate())

	o, err := in.serverStart(t)
	require.NoError(t, err, "the migrated config must start")
	require.True(t, o.Created)
	require.FileExists(t, migrateRootKeyExportPath)
	require.Contains(t, in.rows(t), privateca.ActiveID)
}

// TestAdminTLSMigrate_BackToPrivateCASaysItReusesTheCA: after migrating away
// from private-ca the CA row stays; a migration back with the same names reuses
// it, and the plan says so with that root's fingerprint instead of promising a
// new CA.
func TestAdminTLSMigrate_BackToPrivateCASaysItReusesTheCA(t *testing.T) {
	in := newTLSInstall(t)
	r1 := in.rootFP(t, privateca.ActiveID)
	names := []string{"keyorix.lab.example", "10.20.0.5"}
	migrateTo, migrateApply = "byo", true
	migrateBYOCert, migrateBYOKey, migrateBYOBundle = writeBYOPair(t, in.dir, names...)
	out, err := runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)

	migrateTo, migrateApply, migrateNames = "private-ca", false, names
	migrateBYOCert, migrateBYOKey, migrateBYOBundle = "", "", ""
	migrateRootKeyExportPath = filepath.Join(in.usb, "root2.key")
	out, err = runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	require.Contains(t, out, "reuses it")
	require.Contains(t, out, "keyorix login --server https://keyorix.lab.example:8443 --ca-fingerprint "+r1)
	require.NotContains(t, out, "creates the private CA")
}
