package admin

// tls_migrate.go: `keyorix-server admin tls migrate --to <source>` (ADR-126
// 2.8): write the server.certificates block, with the refusal rules the next
// start applies (#5078: cleartext on the network outside proxy, a network bind
// with only loopback names, proxy without trusted_proxies), and say what every
// client must do. A dry run by default; --apply writes.
//
// Audit: FAIL CLOSED: a source change replaces what clients are asked to trust.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
	"github.com/spf13/cobra"
	"gorm.io/gorm"
)

const eventTLSSourceChanged = "tls.source_changed"

var (
	migrateTo                string
	migrateApply             bool
	migrateNames             []string
	migrateBYOCert           string
	migrateBYOKey            string
	migrateBYOBundle         string
	migrateRootKey           string
	migrateRootKeyExportPath string
	migrateACMEEmail         string
	migrateACMEDirectory     string
	migrateACMEEABKeyID      string
	migrateACMEEABHMACKey    string
)

// migrateAirgap reports the air-gapped build; a variable so a test can stand
// in for it.
var migrateAirgap = config.IsAirgapProfile

var tlsMigrateCmd = &cobra.Command{
	Use:   "migrate --to private-ca|byo|proxy|acme",
	Short: "Move the server to another certificate source (dry run unless --apply)",
	Long: `Writes server.certificates for another certificate source and prints what
every client must do. Without --apply it only prints the plan.

  --to private-ca  the server creates its own CA at the next start and prints
                   its fingerprint; both listeners get tls.enabled. Every client
                   trusts the new root once (keyorix login --ca-fingerprint).
                   --root-key export (default; then --root-key-export-path, a new
                   file on removable media) or discard.
  --to byo         your organisation's certificate: --byo-cert-file,
                   --byo-key-file, optional --byo-ca-bundle-file. It is checked
                   now against every name, as the server checks it at start.
  --to proxy       TLS ends at a proxy or load balancer: server.http.trusted_proxies
                   must list it; the server then answers cleartext only to those
                   peers and loopback.

  --to acme        a public domain (ADR-126 2.6): the server obtains its
                   certificate from Let's Encrypt, or from --acme-directory-url
                   (an internal ACME CA), at the next start; both listeners get
                   tls.enabled. --name must list only DNS names the CA can
                   validate (no IP address, localhost or single-label name).
                   Optional --acme-email, and --acme-eab-key-id-file with
                   --acme-eab-hmac-key-file for a CA that requires external
                   account binding. Clients of a public CA need nothing new;
                   with an internal ACME CA every client trusts its root once.
                   The air-gapped build refuses a public ACME directory.

--name (repeatable) sets server.certificates.names; the default is the names
already configured. A plan the next start would refuse is refused here: a
listener serving cleartext on a network address outside proxy, a network bind
whose names are all loopback, proxy without trusted_proxies, a byo certificate
that does not cover the names, acme without storage encryption (the ACME keys
are sealed in the database) or with names an ACME CA cannot validate. The existing certificate files (for example
certs/server.crt from admin init) are never deleted.

--apply takes the step-up of the other admin key commands (this tree's
exclusive database lock, so stop the server first, and the master passphrase:
--passphrase-fd/-file/-stdin or KEYORIX_MASTER_PASSWORD) and is written to the
audit chain before the config file.

Exit codes: 0 on success (or a plan that would apply), 1 on any refusal.`,
	Args: cobra.NoArgs,
	RunE: runAdminTLSMigrate,
}

func init() {
	f := tlsMigrateCmd.Flags()
	f.StringVar(&migrateTo, "to", "", "The new source: private-ca, byo, proxy or acme (required)")
	f.BoolVar(&migrateApply, "apply", false, "Write the change (default: print the plan only)")
	f.StringArrayVar(&migrateNames, "name", nil, "A DNS name or IP clients use (repeatable; default: the configured names)")
	f.StringVar(&migrateBYOCert, "byo-cert-file", "", "byo: the certificate chain file")
	f.StringVar(&migrateBYOKey, "byo-key-file", "", "byo: its private key file")
	f.StringVar(&migrateBYOBundle, "byo-ca-bundle-file", "", "byo: the CA certificates to verify against (default: the system store)")
	f.StringVar(&migrateRootKey, "root-key", "", "private-ca: export (default) or discard")
	f.StringVar(&migrateRootKeyExportPath, "root-key-export-path", "", "private-ca with root-key export: where the first start writes the encrypted root key")
	f.StringVar(&migrateACMEEmail, "acme-email", "", "acme: contact e-mail registered with the ACME CA")
	f.StringVar(&migrateACMEDirectory, "acme-directory-url", "", "acme: the ACME directory of an internal CA (default: Let's Encrypt)")
	f.StringVar(&migrateACMEEABKeyID, "acme-eab-key-id-file", "", "acme: file holding the external account binding key id")
	f.StringVar(&migrateACMEEABHMACKey, "acme-eab-hmac-key-file", "", "acme: file holding the external account binding HMAC key (0600)")
	tlsCmd.AddCommand(tlsMigrateCmd)
}

// migrationPlan is the config change and what it means for clients.
type migrationPlan struct {
	from   string
	block  config.CertificatesConfig
	fields map[string]any // YAML key path -> value, written by SaveFields
	// reuseRoot is the fingerprint of the CA already in the database that
	// --to private-ca will use (same names); "" when the next start creates one.
	reuseRoot string
}

func runAdminTLSMigrate(cmd *cobra.Command, _ []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	plan, err := planMigration(cfg)
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	w := cmd.OutOrStdout()
	printMigrationPlan(w, cfg, plan)
	if !migrateApply {
		_, _ = fmt.Fprintln(w, "Dry run: nothing was written. Run it again with --apply to write it.")
		return nil
	}
	a, err := openTLSAdmin(cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	path := config.ResolvedPath(configPathFlag)
	desc := fmt.Sprintf("changed server.certificates.source from %s to %s (names %s) in %s", plan.from, plan.block.Source, strings.Join(plan.block.Names, ", "), path)
	return runAuditedAdminAction(cfg, eventTLSSourceChanged, desc, func() error { return config.SaveFields(path, plan.fields) })
}

// planMigration builds the new block and refuses what the next start would.
func planMigration(cfg *config.Config) (*migrationPlan, error) {
	from := cfg.Server.Certificates.Source
	if from == "" {
		from = "legacy (not declared)"
	}
	to := migrateTo
	switch to {
	case config.CertSourcePrivateCA, config.CertSourceBYO, config.CertSourceProxy, config.CertSourceACME:
	case "":
		return nil, errors.New("--to is required: private-ca, byo, proxy or acme")
	default:
		return nil, fmt.Errorf("--to %q is not a certificate source: use private-ca, byo, proxy or acme", to)
	}
	if to == cfg.Server.Certificates.Source {
		return nil, fmt.Errorf("server.certificates.source is already %s", to)
	}
	byoSet := migrateBYOCert != "" || migrateBYOKey != "" || migrateBYOBundle != ""
	caSet := migrateRootKey != "" || migrateRootKeyExportPath != ""
	acmeSet := migrateACMEEmail != "" || migrateACMEDirectory != "" || migrateACMEEABKeyID != "" || migrateACMEEABHMACKey != ""
	if byoSet && to != config.CertSourceBYO || caSet && to != config.CertSourcePrivateCA || acmeSet && to != config.CertSourceACME {
		return nil, fmt.Errorf("the --byo-* flags go with --to byo, the --root-key* flags with --to private-ca and the --acme-* flags with --to acme")
	}
	names := cfg.Server.Certificates.Names
	if len(migrateNames) > 0 {
		names = migrateNames
	}
	b := config.CertificatesConfig{Source: to, Names: slices.Clone(names)}
	cand := *cfg
	fields := map[string]any{}
	reuse := ""
	switch to {
	case config.CertSourcePrivateCA:
		b.PrivateCA = config.PrivateCAConfig{RootKey: migrateRootKey, RootKeyExportPath: migrateRootKeyExportPath}
		if b.PrivateCA.EffectiveRootKey() == config.CertRootKeyExport && b.PrivateCA.RootKeyExportPath == "" {
			return nil, errors.New("--to private-ca with root key export (the default) needs --root-key-export-path: a new file on removable media where the first start writes the encrypted root key (or --root-key discard)")
		}
		enableListenerTLS(&cand, fields)
		var err error
		if reuse, err = requireNoOtherCA(cfg, b.Names); err != nil {
			return nil, err
		}
	case config.CertSourceBYO:
		b.BYO = config.BYOCertConfig{CertFile: migrateBYOCert, KeyFile: migrateBYOKey, CABundleFile: migrateBYOBundle}
	case config.CertSourceACME:
		b.ACME = config.ACMECertConfig{
			DirectoryURL: strings.TrimSpace(migrateACMEDirectory), Email: strings.TrimSpace(migrateACMEEmail),
			EABKeyIDFile: migrateACMEEABKeyID, EABHMACKeyFile: migrateACMEEABHMACKey,
		}
		if err := planACME(cfg, b); err != nil {
			return nil, err
		}
		enableListenerTLS(&cand, fields)
	}
	cand.Server.Certificates = b
	if err := config.ValidateCertificates(&cand); err != nil {
		return nil, err
	}
	if err := servercert.CleartextRuleError(servercert.CleartextOnNetwork(&cand)); err != nil {
		return nil, err
	}
	if err := servercert.LoopbackNamesOnNetwork(&cand); err != nil {
		return nil, err
	}
	if to == config.CertSourceBYO {
		if err := byoCoversNames(b); err != nil {
			return nil, err
		}
	}
	fields["server.certificates"] = b
	return &migrationPlan{from: from, block: b, fields: fields, reuseRoot: reuse}, nil
}

// enableListenerTLS turns TLS on for every enabled listener of cand: under
// private-ca and acme both serve the source's certificate (ADR-126 2.1).
func enableListenerTLS(cand *config.Config, fields map[string]any) {
	for _, l := range []struct {
		key  string
		inst *config.ServerInstanceConfig
	}{{"http", &cand.Server.HTTP}, {"grpc", &cand.Server.GRPC}} {
		if l.inst.Enabled && !l.inst.TLS.Enabled {
			l.inst.TLS.Enabled = true
			fields["server."+l.key+".tls.enabled"] = true
		}
	}
}

// planACME refuses an acme block the next start would refuse before the
// listeners are judged: names an ACME CA cannot validate, a public directory
// in the air-gapped build, a malformed e-mail or directory URL, an external
// account binding that does not load (runACME/acmecert.New read it at start),
// and storage without encryption (runACME refuses it: the ACME account and
// certificate keys are sealed in the database).
func planACME(cfg *config.Config, b config.CertificatesConfig) error {
	if err := config.CheckACMEChoice(b.Names, b.ACME, migrateAirgap()); err != nil {
		return err
	}
	if _, err := acmecert.LoadEAB(b.ACME); err != nil {
		return err
	}
	if !cfg.Storage.Encryption.Enabled {
		return errors.New("source acme keeps its account and certificate keys encrypted in the database and needs encryption enabled (storage.encryption.enabled: true)")
	}
	return nil
}

// requireNoOtherCA refuses private-ca when the database already holds a CA for
// other names: the server would refuse to start on it (a CA covers only its
// names). Without a database or a CA there is nothing to check. A CA for the
// same names is reused by the next start: its root fingerprint is returned.
func requireNoOtherCA(cfg *config.Config, names []string) (string, error) {
	exists, err := adminAuditChainExists(cfg)
	if err != nil || !exists {
		return "", err
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return "", err
	}
	defer closeGormDB(db)
	return requireNoOtherCAIn(db, cfg, names)
}

// requireNoOtherCAIn is requireNoOtherCA on an open handle. A catalog query that
// fails is an error, never "no CA": reading it as absent would let a migration
// pass with the existing CA unread.
func requireNoOtherCAIn(db *gorm.DB, cfg *config.Config, names []string) (string, error) {
	has, err := tableprobe.Exists(db, &models.TLSCA{})
	if err != nil {
		return "", fmt.Errorf("check whether the database holds a private CA: %w", err)
	}
	if !has {
		return "", nil
	}
	rec, err := (&privateca.GormStore{DB: db, Cfg: cfg}).Load(context.Background(), privateca.ActiveID)
	if err != nil || rec == nil {
		return "", err
	}
	if !sameNames(rec.Names, names) {
		return "", fmt.Errorf("the database already holds a private CA (root %s) for the names %s: use those names (--name), or migrate with them and change the names afterwards with `keyorix-server admin tls names`",
			fp(rec), strings.Join(rec.Names, ", "))
	}
	return fp(rec), nil
}

func printMigrationPlan(w io.Writer, cfg *config.Config, p *migrationPlan) {
	pr := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	pr("Certificate source: %s -> %s, names: %s", p.from, p.block.Source, strings.Join(p.block.Names, ", "))
	keys := make([]string, 0, len(p.fields))
	for k := range p.fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	pr("Writes %s in %s; no certificate or key file is deleted.", strings.Join(keys, ", "), config.ResolvedPath(configPathFlag))
	url := ""
	if cfg.Server.HTTP.Enabled {
		url = privateca.ServerURL(p.block.Names, cfg.Server.HTTP.Port)
	}
	switch p.block.Source {
	case config.CertSourcePrivateCA:
		if p.reuseRoot != "" {
			pr("Clients: the database already holds a private CA for these names, and the next start reuses it (no new root, nothing is exported): root %s. The old certificate is no longer presented: every client trusts that root once; every CLI runs %s.",
				p.reuseRoot, privateca.LoginCommand(url, p.reuseRoot))
			break
		}
		pr("Clients: the next start creates the private CA (it needs %s or root_key_passphrase_file for the export) and prints its fingerprint. The old certificate is no longer presented: every client trusts the new root once; every CLI runs %s.",
			privateca.PassphraseEnv, privateca.LoginCommand(url, "<the printed fingerprint>"))
	case config.CertSourceBYO:
		pr("Clients: those that trust your organisation's CA need nothing new; a CLI that does not, sets ca_file to that CA (keyorix --ca-file <org-ca.pem> login).")
	case config.CertSourceProxy:
		pr("Clients: they connect through the proxy and trust its certificate; the server answers cleartext only to %s and loopback.", strings.Join(cfg.Server.HTTP.TrustedProxies, ", "))
	case config.CertSourceACME:
		printACMEPlan(pr, cfg, p.block.ACME)
	}
}

// printACMEPlan says how the next start obtains the ACME certificate and what
// clients must trust.
func printACMEPlan(pr func(string, ...any), cfg *config.Config, a config.ACMECertConfig) {
	host := a.ACMEDirectoryHost()
	if acmecert.ChallengeFor(cfg.Server.HTTP.Port) == acmecert.ChallengeTLSALPN {
		pr("Certificate: the next start obtains it from %s, which validates TLS-ALPN-01 on the HTTPS listener (port 443): the names must resolve to this server and port 443 must reach it.", host)
	} else {
		pr("Certificate: the next start obtains it from %s, which validates HTTP-01 on port 80 (the HTTPS listener is on port %s): the names must resolve to this server and port 80 must reach it.", host, cfg.Server.HTTP.Port)
	}
	pr("Until a certificate is obtained, HTTPS handshakes fail: Keyorix never serves a self-signed certificate in its place (see `keyorix-server admin tls status` and the server log).")
	if a.DirectoryURL == "" {
		pr("Clients: the certificate chains to Let's Encrypt, which the system trust stores already hold, so clients need nothing new; a CLI whose ca_file names the old certificate or CA (a ca_file replaces the system roots) runs keyorix config unset ca_file.")
		return
	}
	pr("Clients: the certificate chains to the root of the ACME CA at %s: every client trusts that root once; a CLI sets ca_file to it (keyorix --ca-file <acme-ca-root.pem> login).", host)
}
