package admin

// tls_migrate_acme_flags_test.go: the --acme-* flags of `admin tls migrate
// --to acme` and every acme refusal: each names the next start's real reason,
// never "not served", and nothing is written or audited.

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestAdminTLSMigrate_ACMEInternalCAClients: with an internal ACME CA the plan
// says every client trusts that CA's root, and the air-gapped build accepts it.
func TestAdminTLSMigrate_ACMEInternalCAClients(t *testing.T) {
	in := legacyInstall(t, "")
	clearEABEnv(t)
	migrateAirgap = func() bool { return true }
	migrateTo, migrateNames = "acme", []string{"keyorix.corp.example"}
	migrateACMEDirectory, migrateACMEEmail = "https://ca.corp.example/acme/acme/directory", "ops@corp.example"
	out, err := runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	require.Contains(t, out, "obtains it from ca.corp.example")
	require.Contains(t, out, "root of the ACME CA at ca.corp.example: every client trusts that root once")
	require.NotContains(t, out, "Let's Encrypt")
	require.Empty(t, in.tlsEvents(t))

	migrateApply = true
	out, err = runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	cfg, err := config.Load(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, config.ACMECertConfig{DirectoryURL: "https://ca.corp.example/acme/acme/directory", Email: "ops@corp.example"}, cfg.Server.Certificates.ACME)
}

// TestAdminTLSMigrate_ACMERefusals: every refusal, in a dry run and with
// --apply, names its real reason; none is "not served", and nothing is
// written or audited.
func TestAdminTLSMigrate_ACMERefusals(t *testing.T) {
	cases := []struct {
		name, serverExtra string
		names             []string
		set               func(t *testing.T, dir string)
		want              string
	}{
		{name: "an IP address among the names", names: []string{"demo.keyorix.com", "10.20.0.5"}, want: `"10.20.0.5" cannot be in an ACME certificate`},
		{name: "only localhost", names: []string{"localhost"}, want: "must list the domain the ACME certificate is for"},
		{name: "a single-label name", names: []string{"keyorix"}, want: `"keyorix" cannot be in an ACME certificate`},
		{name: "air-gapped build with Let's Encrypt", names: []string{"demo.keyorix.com"},
			set:  func(*testing.T, string) { migrateAirgap = func() bool { return true } },
			want: config.ErrPublicACMEInAirgapBuild.Error()},
		{name: "a directory that is not https", names: []string{"demo.keyorix.com"},
			set:  func(*testing.T, string) { migrateACMEDirectory = "http://ca.corp.example/directory" },
			want: "directory_url must be an https URL"},
		{name: "an e-mail with a display name", names: []string{"demo.keyorix.com"},
			set:  func(*testing.T, string) { migrateACMEEmail = "Ops <ops@keyorix.com>" },
			want: "email must be one plain e-mail address"},
		{name: "an EAB key id without the HMAC key", names: []string{"demo.keyorix.com"},
			set:  func(_ *testing.T, dir string) { migrateACMEEABKeyID = filepath.Join(dir, "kid") },
			want: "eab_key_id_file and server.certificates.acme.eab_hmac_key_file go together"},
		{name: "EAB files that do not exist", names: []string{"demo.keyorix.com"},
			set: func(_ *testing.T, dir string) {
				migrateACMEEABKeyID, migrateACMEEABHMACKey = filepath.Join(dir, "no-kid"), filepath.Join(dir, "no-hmac")
			},
			want: "server.certificates.acme.eab_key_id_file"},
		{name: "auto_cert on the HTTP listener", serverExtra: "    tls:\n      auto_cert: true\n      domains: [demo.keyorix.com]\n", names: []string{"demo.keyorix.com"},
			want: "source acme replaces auto_cert"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := legacyInstall(t, c.serverExtra)
			clearEABEnv(t)
			migrateTo, migrateNames = "acme", c.names
			if c.set != nil {
				c.set(t, in.dir)
			}
			if config.IsAirgapProfile() && migrateACMEDirectory == "" && c.want != config.ErrPublicACMEInAirgapBuild.Error() {
				// The air-gapped build judges the default Let's Encrypt directory
				// first; an internal CA lets the case reach its own refusal.
				migrateACMEDirectory = "https://ca.corp.example/acme/acme/directory"
			}
			for _, apply := range []bool{false, true} {
				migrateApply = apply
				_, err := runTLS(t, runAdminTLSMigrate)
				require.Error(t, err)
				require.Contains(t, err.Error(), "nothing was changed")
				require.Contains(t, err.Error(), c.want)
				require.NotContains(t, err.Error(), "does not serve")
			}
			require.Empty(t, in.tlsEvents(t))
		})
	}
}

// TestPlanMigration_ACMEListenerAndStorageRefusals: the refusals the fixture
// config cannot express (it always enables encryption and the HTTP listener)
// are judged on the plan directly.
func TestPlanMigration_ACMEListenerAndStorageRefusals(t *testing.T) {
	skipACMEDefaultDirectoryInAirgap(t)
	resetTLSFlags(t)
	clearEABEnv(t)
	base := func() *config.Config {
		c := &config.Config{}
		c.Storage.Encryption.Enabled = true
		c.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: "443"}
		return c
	}
	migrateTo, migrateNames = "acme", []string{"demo.keyorix.com"}

	plan, err := planMigration(base())
	require.NoError(t, err, "the known-good case must pass, or the refusals below prove nothing")
	require.Equal(t, true, plan.fields["server.http.tls.enabled"])

	noEnc := base()
	noEnc.Storage.Encryption.Enabled = false
	_, err = planMigration(noEnc)
	require.ErrorContains(t, err, "needs encryption enabled (storage.encryption.enabled: true)")

	noHTTP := base()
	noHTTP.Server.HTTP.Enabled = false
	_, err = planMigration(noHTTP)
	require.ErrorContains(t, err, "server.http.enabled is false")

	migrateBYOCert = "server.crt"
	_, err = planMigration(base())
	require.ErrorContains(t, err, "the --acme-* flags with --to acme")
	migrateBYOCert = ""
	migrateTo, migrateACMEEmail = "proxy", "ops@keyorix.com"
	_, err = planMigration(base())
	require.ErrorContains(t, err, "the --acme-* flags with --to acme")
}
