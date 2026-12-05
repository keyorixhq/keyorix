package admin

// tls_names.go: `keyorix-server admin tls names add|remove <name>...`
// (ADR-126 2.11): change server.certificates.names, the names the server
// certificate carries, and get a certificate for them.
//
// Audit, by what the change does to trust:
//   - add (every source) and any private-ca change: FAIL CLOSED. A new name
//     widens what the server is trusted for; under private-ca the change stages
//     a new root for clients to trust (a CA's name constraints are exactly its
//     names, decision 9, so new names need a new CA).
//   - remove under byo, acme, proxy: OWED (written right after the change, a
//     failed write exits non-zero): it only narrows the names.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/tlsreload"
	"github.com/keyorixhq/keyorix/internal/version"
	"github.com/spf13/cobra"
)

const eventTLSNamesChanged = "tls.names_changed"

var (
	namesConfirm    bool
	namesExportPath string
)

var tlsNamesCmd = &cobra.Command{
	Use:   "names",
	Short: "Add or remove server certificate names (server.certificates.names)",
	Long: `Changes server.certificates.names, the DNS names and IP addresses clients
use to reach the server, and what the server certificate covers:

  keyorix-server admin tls names add <name>... --confirm
  keyorix-server admin tls names remove <name>... --confirm

Each name is checked like the config (exact DNS names or IP literals; no
wildcards). A change that leaves no names, or that the next start would
refuse (for example a listener bound to a network address with only loopback
names), is refused.

What happens next depends on server.certificates.source:
  private-ca  a CA permits exactly its names, so the change stages a CA
              rotation for the new names (see rotate-ca; same root-key export
              rules, --root-key-export-path names the new file). The names are
              written when you run "admin tls rotate-ca --activate --confirm".
  byo         the current certificate must already cover every new name;
              replace it first, then add the name.
  acme        the names are written; the server obtains a certificate for
              them at its next start.
  proxy       the names are written; the proxy's certificate must cover them.

Step-up: --confirm, this tree's exclusive database lock (stop the server
first) and the master passphrase (--passphrase-fd/-file/-stdin or
KEYORIX_MASTER_PASSWORD). Every change is written to the audit chain.

Exit codes: 0 on success, 1 on any refusal or failure.`,
}

func init() {
	for _, c := range []*cobra.Command{
		{Use: "add <name>...", Short: "Add names to the server certificate", Args: cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error { return runAdminTLSNames(cmd, args, true) }},
		{Use: "remove <name>...", Short: "Remove names from the server certificate", Args: cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error { return runAdminTLSNames(cmd, args, false) }},
	} {
		c.Flags().BoolVar(&namesConfirm, "confirm", false, "Required: acknowledge that this changes what the server certificate covers")
		c.Flags().StringVar(&namesExportPath, "root-key-export-path", "", "private-ca: where to write the new root's encrypted key (a new file on removable media)")
		tlsNamesCmd.AddCommand(c)
	}
	tlsCmd.AddCommand(tlsNamesCmd)
}

// newNameList applies add or remove to the configured names. Each argument
// must be a valid name; adding a listed name or removing an unlisted one is
// refused, and so is an empty result.
func newNameList(current, args []string, add bool) ([]string, error) {
	cur, err := localca.ParseNames(current)
	if len(current) > 0 && err != nil {
		return nil, fmt.Errorf("server.certificates.names in the config is not valid: %w", err)
	}
	have := cur.All()
	out := slices.Clone(have)
	for _, a := range args {
		n, err := localca.ParseNames([]string{a})
		if err != nil {
			return nil, fmt.Errorf("%q: %w", a, err)
		}
		name := n.All()[0]
		i := slices.Index(out, name)
		switch {
		case add && i >= 0:
			return nil, fmt.Errorf("%s is already in server.certificates.names", name)
		case add:
			out = append(out, name)
		case i < 0:
			return nil, fmt.Errorf("%s is not in server.certificates.names (%s)", name, strings.Join(have, ", "))
		default:
			out = slices.Delete(out, i, i+1)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("that would leave server.certificates.names empty: the server certificate needs at least one name clients use")
	}
	n, err := localca.ParseNames(out)
	if err != nil {
		return nil, err
	}
	return n.All(), nil // canonical order: DNS names, then addresses
}

func runAdminTLSNames(cmd *cobra.Command, args []string, add bool) error {
	if !namesConfirm {
		return errTLSNotConfirmed
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cc := cfg.Server.Certificates
	if cc.Source == "" {
		return errors.New("nothing was changed: server.certificates.source is not set, so the server does not use server.certificates.names; declare a source first with `keyorix-server admin tls migrate`")
	}
	names, err := newNameList(cc.Names, args, add)
	if err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	cand := *cfg
	cand.Server.Certificates.Names = names
	if err := config.ValidateCertificates(&cand); err != nil {
		return fmt.Errorf("nothing was changed: the next start would refuse the new names: %w", err)
	}
	if err := servercert.LoopbackNamesOnNetwork(&cand); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	if cc.Source == config.CertSourceBYO {
		if err := byoCoversNames(cand.Server.Certificates); err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		}
	}
	if namesExportPath != "" && cc.Source != config.CertSourcePrivateCA {
		return errors.New("nothing was changed: --root-key-export-path applies only to source private-ca")
	}
	a, err := openTLSAdmin(cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	if cc.Source == config.CertSourcePrivateCA {
		if err := rotateTo(cmd, a, privateca.RotateStage, names, namesExportPath, eventTLSNamesChanged); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "server.certificates.names stays %s until the activation writes %s.\n",
			strings.Join(cc.Names, ", "), strings.Join(names, ", "))
		return nil
	}

	path := config.ResolvedPath(configPathFlag)
	desc := fmt.Sprintf("changed server.certificates.names (source %s) from %s to %s", cc.Source, strings.Join(cc.Names, ", "), strings.Join(names, ", "))
	save := func() error {
		return config.SaveFields(path, map[string]any{"server.certificates.names": names})
	}
	if add {
		if err := runAuditedAdminAction(cfg, eventTLSNamesChanged, desc, save); err != nil {
			return err
		}
	} else {
		if err := save(); err != nil {
			return err
		}
		if err := auditAdminAction(cfg, eventTLSNamesChanged, desc); err != nil {
			return fmt.Errorf("the names were changed, but this is not recorded in the audit chain (the record is owed): %w", err)
		}
	}
	next := map[string]string{
		config.CertSourceBYO:   "The server checks its certificate against the new names at its next start (and on every reload).",
		config.CertSourceACME:  "The server obtains a certificate for the new names at its next start.",
		config.CertSourceProxy: "The proxy's certificate must cover the new names; Keyorix does not see it.",
	}[cc.Source]
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), next)
	return nil
}

// byoCoversNames refuses a names change the current byo certificate does not
// cover: the server would refuse to start on it (ADR-126 2.5).
func byoCoversNames(c config.CertificatesConfig) error {
	v, err := servercert.NewBYOValidator(c, version.BuildDate)
	if err != nil {
		return err
	}
	pair, err := tlsreload.LoadPair(c.BYO.CertFile, c.BYO.KeyFile)
	if err != nil {
		return fmt.Errorf("server.certificates.byo: %w", err)
	}
	if err := v.Check(pair).Err(); err != nil {
		return fmt.Errorf("the current byo certificate (%s) would be refused with the new names, so the server would not start: %w. Replace the certificate first, then change the names", c.BYO.CertFile, err)
	}
	return nil
}
