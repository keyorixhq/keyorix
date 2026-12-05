package admin

import (
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/acmecert"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/spf13/cobra"
)

var tlsStatusCAPEM bool

var tlsCmd = &cobra.Command{
	Use:   "tls",
	Short: "The server's own TLS certificate (ADR-126)",
}

var tlsStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Print the server certificate source: the private CA, or the ACME certificates",
	Long: `With server.certificates.source: acme it prints the ACME directory host,
the active challenge and, for each obtained certificate, its name and expiry
(notAfter), from the database's public columns.

Otherwise it prints the block the server prints when it creates its private CA
(server.certificates.source: private-ca): the names, the CA fingerprint to
compare on each client, where the root key was exported, and the commands to
trust the CA. It reads only public data from the database: it needs no
encryption key, takes no lock and works while the server runs.

--ca-pem prints the CA certificate (PEM) instead, for example:
  keyorix-server admin tls status --ca-pem > ca.pem
While a CA rotation is staged (admin tls rotate-ca), it prints the current
and the next root, so clients trust both before the switch: first compare
the next root's fingerprint with the one rotate-ca printed.

It reads the database without the keys, so it cannot tell a certificate
someone with database write access replaced: before clients trust it, compare
the fingerprint with the one the server printed at its first start (or
export_ca_file, which the server writes from the CA it verified).

Exit codes: 0 on success, 1 when there is no private CA or the database
cannot be read (see the printed error message).`,
	RunE: runAdminTLSStatus,
}

func init() {
	tlsStatusCmd.Flags().BoolVar(&tlsStatusCAPEM, "ca-pem", false, "Print the CA certificate as PEM instead of the status block")
	tlsCmd.AddCommand(tlsStatusCmd)
	rootCmd.AddCommand(tlsCmd)
}

func runAdminTLSStatus(cmd *cobra.Command, _ []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	return printTLSStatus(cmd, cfg, tlsStatusCAPEM)
}

// errNoPrivateCA: the database holds no private CA (yet).
var errNoPrivateCA = errors.New("there is no private CA in the database: it is created at the first server start with server.certificates.source: private-ca")

func printTLSStatus(cmd *cobra.Command, cfg *config.Config, caPEM bool) error {
	w := cmd.OutOrStdout()
	if cfg.Server.Certificates.Source == config.CertSourceACME && caPEM {
		return errors.New("--ca-pem is for source private-ca: an ACME certificate chains to its CA's public root, which clients already trust")
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return err
	}
	defer closeGormDB(db)
	if cfg.Server.Certificates.Source == config.CertSourceACME {
		st, err := acmecert.ReadStatus(cmd.Context(), db, cfg)
		if err != nil {
			return err
		}
		acmecert.WriteStatus(w, st, time.Now())
		return nil
	}
	if !db.Migrator().HasTable(&models.TLSCA{}) {
		return errNoPrivateCA
	}
	store := &privateca.GormStore{DB: db, Cfg: cfg}
	rec, err := store.Load(cmd.Context(), privateca.ActiveID)
	if err != nil {
		return fmt.Errorf("the private CA row could not be read: %w", err)
	}
	if rec == nil {
		return errNoPrivateCA
	}
	if caPEM {
		roots, err := privateca.PublishedRoots(cmd.Context(), store)
		if err != nil {
			return err
		}
		for _, r := range roots {
			if err := pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: r}); err != nil {
				return err
			}
		}
		return nil
	}
	st, err := privateca.StatusOf(rec)
	if err != nil {
		return err
	}
	pen, err := store.Load(cmd.Context(), privateca.PendingID)
	if err != nil {
		return fmt.Errorf("the staged private CA row could not be read: %w", err)
	}
	if pen != nil {
		st.PendingFingerprint, st.PendingNames = fp(pen), pen.Names
	}
	st.ExportCAFile = cfg.Server.Certificates.PrivateCA.ExportCAFile
	if cfg.Server.HTTP.Enabled {
		st.ServerURL = privateca.ServerURL(st.Names, cfg.Server.HTTP.Port)
	}
	privateca.WriteBanner(w, st, false)
	if cfg.Server.Certificates.Source != config.CertSourcePrivateCA {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "note: server.certificates.source is %q in this config, so the server does not serve this CA's certificates\n", cfg.Server.Certificates.Source)
	}
	return nil
}
