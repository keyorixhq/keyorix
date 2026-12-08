package admin

// tls_migrate_acme_test.go: `admin tls migrate --to acme` (ADR-126 2.8, #5246)
// is accepted like the other sources. These tests use only symbols that exist
// before the fix, so they fail on the stale refusal itself (red proof); the
// --acme-* flags and the refusal paths are in tls_migrate_acme_flags_test.go.

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/testutil/srcpath"
)

type nopACMEAudit struct{}

func (nopACMEAudit) AuditTLSACMECertificateObtained(context.Context, acmecert.Obtained) error {
	return nil
}

type nopACMESealer struct{}

func (nopACMESealer) Seal(pt, _ []byte) ([]byte, error) { return pt, nil }
func (nopACMESealer) Open(ct, _ []byte) ([]byte, error) { return ct, nil }

// skipACMEDefaultDirectoryInAirgap skips a test whose subject is the default
// (Let's Encrypt) directory: the air-gapped build refuses it by design
// (config.ErrPublicACMEInAirgapBuild), so there is nothing to accept. The
// air-gapped acceptance is TestAdminTLSMigrate_ACMEInternalCAClients and the
// refusal is the "air-gapped build with Let's Encrypt" case of
// TestAdminTLSMigrate_ACMERefusals.
func skipACMEDefaultDirectoryInAirgap(t *testing.T) {
	t.Helper()
	if config.IsAirgapProfile() {
		t.Skip("the air-gapped build refuses the default Let's Encrypt directory this test migrates to")
	}
}

func clearEABEnv(t *testing.T) {
	t.Helper()
	for _, v := range []string{acmecert.EABKeyIDEnv, acmecert.EABHMACKeyEnv, acmecert.EABKeyIDEnv + "_FILE", acmecert.EABHMACKeyEnv + "_FILE"} {
		t.Setenv(v, "")
	}
}

// TestAdminTLSMigrate_ACMEDryRunThenApply: --to acme prints the plan (which
// challenge the CA validates, that handshakes fail until a certificate is
// obtained, what clients do) and writes nothing; --apply writes the block and
// tls.enabled, records tls.source_changed, and the written config passes the
// start's validation and builds the start's ACME source.
func TestAdminTLSMigrate_ACMEDryRunThenApply(t *testing.T) {
	skipACMEDefaultDirectoryInAirgap(t)
	in := legacyInstall(t, "")
	clearEABEnv(t)
	before, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	migrateTo, migrateNames = "acme", []string{"demo.keyorix.com"}

	out, err := runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	require.Contains(t, out, "legacy (not declared) -> acme")
	require.Contains(t, out, "server.http.tls.enabled")
	require.Contains(t, out, "validates HTTP-01 on port 80 (the HTTPS listener is on port 8443)")
	require.Contains(t, out, "never serves a self-signed certificate")
	require.Contains(t, out, "chains to Let's Encrypt")
	require.Contains(t, out, "keyorix config unset ca_file")
	require.Contains(t, out, "Dry run: nothing was written")
	after, err := os.ReadFile(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Empty(t, in.tlsEvents(t))

	migrateApply = true
	out, err = runTLS(t, runAdminTLSMigrate)
	require.NoError(t, err, out)
	require.Equal(t, []string{eventTLSSourceChanged}, in.tlsEvents(t))
	cfg, err := config.Load(in.cfgPath)
	require.NoError(t, err)
	require.Equal(t, config.CertSourceACME, cfg.Server.Certificates.Source)
	require.Equal(t, []string{"demo.keyorix.com"}, cfg.Server.Certificates.Names)
	require.Equal(t, config.ACMECertConfig{}, cfg.Server.Certificates.ACME, "no --acme-* flag: Let's Encrypt, no contact, no binding")
	require.True(t, cfg.Server.HTTP.TLS.Enabled)
	require.NoError(t, cfg.Validate(), "the migrated config must pass the start's validation")
	withProbeDB(t, in.dbPath, func(db *gorm.DB) {
		_, err := acmecert.New(cfg, acmecert.Deps{DB: db, Sealer: nopACMESealer{}, Audit: nopACMEAudit{}, Replica: "test"})
		require.NoError(t, err, "the start's ACME source must build from the migrated config")
	})
}

// TestPlanMigration_EverySourceIsATarget: every CertSource* constant declared
// in internal/config is a migrate target. A refusal may name a missing flag or
// a rule of the next start, never "not a certificate source" or "not served"
// (the stale acme refusal, #5246). Read from the source, so a new source fails
// here until migrate handles it.
func TestPlanMigration_EverySourceIsATarget(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(srcpath.RepoRoot(), "internal/config/config_certificates.go"), nil, 0)
	require.NoError(t, err)
	var sources []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, id := range vs.Names {
			if i >= len(vs.Values) || !strings.HasPrefix(id.Name, "CertSource") {
				continue
			}
			if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				sources = append(sources, v)
			}
		}
		return true
	})
	require.Contains(t, sources, config.CertSourceACME, "the source list was not read")

	for _, src := range sources {
		t.Run(src, func(t *testing.T) {
			resetTLSFlags(t)
			clearEABEnv(t)
			cfg := &config.Config{}
			cfg.Storage.Encryption.Enabled = true
			cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: "127.0.0.1", Port: "443"}
			migrateTo, migrateNames = src, []string{"demo.keyorix.com"}
			_, err := planMigration(cfg)
			if err != nil {
				require.NotContains(t, err.Error(), "not a certificate source")
				require.NotContains(t, err.Error(), "does not serve")
			}
		})
	}
}
