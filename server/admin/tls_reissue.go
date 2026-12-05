package admin

// tls_reissue.go: `keyorix-server admin tls reissue-issuer --root-key <file>`
// (ADR-126 2.3). Audit: FAIL CLOSED: the command replaces the certificate
// that signs every server certificate, so it is recorded before anything is
// written.

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/secretenv"
	"github.com/spf13/cobra"
)

const eventTLSIssuerReissued = "tls.issuer_reissued"

var (
	reissueConfirm bool
	reissueRootKey string
)

var tlsReissueIssuerCmd = &cobra.Command{
	Use:   "reissue-issuer",
	Short: "Re-create the private CA's issuer from the exported root key; clients keep their trust",
	Long: `Re-creates the private CA's issuing certificate and key from the root key
exported at CA creation (server.certificates.private_ca.root_key: export). The
root stays, so no client has to trust anything new; use it when the issuer key
or its database row was lost, or to replace the issuer before it expires.

It is not a compromise response: the old issuer certificate stays valid for
the names until it expires, and there is no revocation for a private CA. After
a compromise use "keyorix-server admin tls rotate-ca --compromised".

--root-key names the export file. It must be a regular file, mode 0600 or
0400, owned by the account running this command or root (the same rule as the
other key files); its contents are never printed or logged. The passphrase
comes from KEYORIX_CA_ROOT_KEY_PASSPHRASE (or its _FILE form) or
server.certificates.private_ca.root_key_passphrase_file, never from an
argument. The root key exists in memory only until the new issuer is signed.

Step-up: --confirm, this tree's exclusive database lock (stop the server
first) and the master passphrase (--passphrase-fd/-file/-stdin or
KEYORIX_MASTER_PASSWORD). The change is written to the audit chain first. The
server issues its next certificate from the new issuer at its next start.

Exit codes: 0 on success, 1 on any refusal or failure (nothing changed).`,
	Args: cobra.NoArgs,
	RunE: runAdminTLSReissueIssuer,
}

func init() {
	f := tlsReissueIssuerCmd.Flags()
	f.BoolVar(&reissueConfirm, "confirm", false, "Required: acknowledge that this replaces the CA's issuing certificate")
	f.StringVar(&reissueRootKey, "root-key", "", "The root key export file written when the CA was created (required)")
	tlsCmd.AddCommand(tlsReissueIssuerCmd)
}

func runAdminTLSReissueIssuer(cmd *cobra.Command, _ []string) error {
	if !reissueConfirm {
		return errTLSNotConfirmed
	}
	if reissueRootKey == "" {
		return fmt.Errorf("nothing was changed: --root-key is required: the root key export file written when the CA was created")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := requirePrivateCA(cfg, "reissue-issuer"); err != nil {
		return err
	}
	blob, err := readRootKeyFile(reissueRootKey)
	if err != nil {
		return err
	}
	defer clear(blob)
	pass, err := privateca.ReadRootKeyPassphrase(cfg.Server.Certificates.PrivateCA)
	if err != nil {
		return fmt.Errorf("nothing was changed: the root key export is encrypted and %w", err)
	}
	defer clear(pass)
	a, err := openTLSAdmin(cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	ctx := cmd.Context()
	pl, err := privateca.PlanReissue(ctx, a.deps(), blob, pass)
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	oldIssuer, newIssuer := localca.Fingerprint(pl.Current.IssuerCertDER), localca.Fingerprint(pl.New.IssuerCertDER)
	desc := fmt.Sprintf("re-issued the private CA's issuer from the exported root key: root %s kept, issuer %s replaced by %s, names %s",
		fp(pl.Current), oldIssuer, newIssuer, privateca.NamesString(pl.New.Names))
	if err := runAuditedAdminAction(cfg, eventTLSIssuerReissued, desc, func() error { return pl.Commit(ctx, a.deps()) }); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Clients keep trusting root %s: nothing changes for them. The server issues its certificates from the new issuer from its next start (a test certificate verified for every name).\n", fp(pl.Current))
	return nil
}

// readRootKeyFile reads the export under the key-file rule (regular file,
// 0600/0400, owned by this account or root), judged on the descriptor read.
// Errors name the path and the problem, never the contents.
func readRootKeyFile(path string) ([]byte, error) {
	f, info, err := secretenv.OpenRegular(path, 0)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: --root-key %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	if err := secretenv.CheckInfo(info); err != nil {
		return nil, fmt.Errorf("nothing was changed: --root-key %s: %w", path, err)
	}
	data, err := secretenv.ReadCapped(f, info)
	if err != nil {
		return nil, fmt.Errorf("nothing was changed: --root-key %s: %w", path, err)
	}
	return data, nil
}
