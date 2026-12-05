package admin

// tls_rotate.go: `keyorix-server admin tls rotate-ca` (ADR-126 2.3, 2.9).
//
// Audit (admin_cli actor, admin_audit_failclosed.go):
//   - stage, activate, --now, --compromised: FAIL CLOSED (audit first, nothing
//     changed when the record cannot be written). Each adds or replaces a root
//     that clients are told to trust: widening or replacing trust is never done
//     unrecorded.
//   - --cancel: OWED (the change first, the record strictly after, a failed
//     write exits non-zero). It only removes a staged root that was never
//     served: narrowing trust must not wait for an audit outage to end.

import (
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/spf13/cobra"
)

// Audit event types of the tls subcommands (ADR-126 2.13 names tls.ca_rotated,
// tls.names_changed and tls.source_changed; the others are this PR's).
const (
	eventTLSCARotationStaged    = "tls.ca_rotation_staged"
	eventTLSCARotated           = "tls.ca_rotated"
	eventTLSCARotationCancelled = "tls.ca_rotation_cancelled"
)

var (
	rotateCAConfirm     bool
	rotateCAActivate    bool
	rotateCACancel      bool
	rotateCANow         bool
	rotateCACompromised bool
	rotateCALockOut     bool
	rotateCAExportPath  string
)

var tlsRotateCACmd = &cobra.Command{
	Use:   "rotate-ca",
	Short: "Replace the private CA; staged by default, so no client loses access",
	Long: `Replaces the private CA (server.certificates.source: private-ca) with a new
root and issuer, in two steps by default so no client loses access:

  1. rotate-ca --confirm
     creates the new CA (its root key exported or discarded per
     server.certificates.private_ca.root_key, with the same passphrase rules as
     the first start) and stages it. The server keeps serving the current CA;
     "admin tls status --ca-pem" now prints both roots, so clients can trust
     the new one before the switch.
  2. rotate-ca --activate --confirm
     switches: the server serves the new CA from its next start, and the old
     CA's row, issuer key included, is deleted. Every CLI then pins the new CA
     with the printed "keyorix login --ca-fingerprint" command (there is no
     trust-on-first-use).

--cancel --confirm deletes a staged CA instead.

--now creates and switches in one step, and --compromised does so after a
compromise (a staged CA is deleted too; remove the old root from every client
store). Both lock out every client until it trusts the new root, so both also
need --lock-out-clients.

The new root's export needs a new file: --root-key-export-path (absolute, on
removable media, outside the server's directories), or edit
root_key_export_path. The passphrase comes from KEYORIX_CA_ROOT_KEY_PASSPHRASE
(or its _FILE form) or root_key_passphrase_file, never from an argument.

Step-up: --confirm, this tree's exclusive database lock (stop the server
first) and the master passphrase (--passphrase-fd/-file/-stdin or
KEYORIX_MASTER_PASSWORD). Every change is written to the audit chain first;
--cancel is recorded right after it.

Exit codes: 0 on success, 1 on any refusal or failure (nothing changed unless
the message says so).`,
	Args: cobra.NoArgs,
	RunE: runAdminTLSRotateCA,
}

func init() {
	f := tlsRotateCACmd.Flags()
	f.BoolVar(&rotateCAConfirm, "confirm", false, "Required: acknowledge that this changes the CA clients trust")
	f.BoolVar(&rotateCAActivate, "activate", false, "Switch to the staged CA")
	f.BoolVar(&rotateCACancel, "cancel", false, "Delete the staged CA")
	f.BoolVar(&rotateCANow, "now", false, "Create and switch in one step (needs --lock-out-clients)")
	f.BoolVar(&rotateCACompromised, "compromised", false, "Replace a compromised CA at once, deleting a staged one too (needs --lock-out-clients)")
	f.BoolVar(&rotateCALockOut, "lock-out-clients", false, "Accept that every client is refused until it trusts the new root (--now, --compromised)")
	f.StringVar(&rotateCAExportPath, "root-key-export-path", "", "Where to write the new root's encrypted key (a new file on removable media)")
	tlsRotateCACmd.MarkFlagsMutuallyExclusive("activate", "cancel", "now", "compromised")
	tlsCmd.AddCommand(tlsRotateCACmd)
}

func runAdminTLSRotateCA(cmd *cobra.Command, _ []string) error {
	if !rotateCAConfirm {
		return errTLSNotConfirmed
	}
	oneStep := rotateCANow || rotateCACompromised
	if oneStep && !rotateCALockOut {
		return fmt.Errorf("nothing was changed: --now and --compromised switch to a root no client trusts yet, so every client (CLI, browser, service) is refused until it trusts the new root. " +
			"Without a compromise, stage instead (rotate-ca --confirm, trust the new root on the clients, then --activate). To go ahead, add --lock-out-clients")
	}
	if !oneStep && rotateCALockOut {
		return fmt.Errorf("nothing was changed: --lock-out-clients applies only to --now and --compromised")
	}
	if (rotateCAActivate || rotateCACancel) && rotateCAExportPath != "" {
		return fmt.Errorf("nothing was changed: --root-key-export-path applies only when a new root is created (rotate-ca --confirm, --now, --compromised), not to --activate or --cancel")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := requirePrivateCA(cfg, "rotate-ca"); err != nil {
		return err
	}
	a, err := openTLSAdmin(cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	ctx := cmd.Context()
	switch {
	case rotateCAActivate:
		return activateRotation(cmd, a)
	case rotateCACancel:
		pl, err := privateca.PlanCancel(ctx, a.deps())
		if err != nil {
			return err
		}
		desc := fmt.Sprintf("cancelled the staged private CA rotation: root %s (names %s) deleted, never served", fp(pl.Pending), privateca.NamesString(pl.Pending.Names))
		if err := pl.Commit(ctx, a.deps()); err != nil {
			return err
		}
		if err := auditAdminAction(cfg, eventTLSCARotationCancelled, desc); err != nil {
			return fmt.Errorf("the staged CA was deleted, but this is not recorded in the audit chain (the record is owed): %w", err)
		}
		if pl.Pending.RootKeyExportPath != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Destroy its root-key export %s and remove its root from any client that already trusts it.\n", pl.Pending.RootKeyExportPath)
		}
		return nil
	}
	kind := privateca.RotateStage
	switch {
	case rotateCANow:
		kind = privateca.RotateNow
	case rotateCACompromised:
		kind = privateca.RotateCompromised
	}
	return rotateTo(cmd, a, kind, cfg.Server.Certificates.Names, rotateCAExportPath, eventTLSCARotationStaged)
}

func fp(r *privateca.CARow) string { return localca.Fingerprint(r.RootCertDER) }

// rotateTo plans a new CA for names, writes its audit record (stageEvent for a
// staged rotation, tls.ca_rotated for a one-step one) and commits it.
func rotateTo(cmd *cobra.Command, a *tlsAdmin, kind privateca.RotationKind, names []string, exportPath, stageEvent string) error {
	ctx := cmd.Context()
	pc := a.cfg.Server.Certificates.PrivateCA
	if exportPath != "" {
		pc.RootKeyExportPath = exportPath
	}
	pl, err := privateca.PlanRotation(ctx, a.deps(), kind, pc, names)
	if err != nil {
		return rotationError(err)
	}
	defer pl.Wipe()
	event, desc := stageEvent, fmt.Sprintf("staged a private CA rotation: new root %s for names %s next to the current root %s (not served until --activate)",
		fp(pl.New), privateca.NamesString(pl.New.Names), fp(pl.Current))
	if kind != privateca.RotateStage {
		event = eventTLSCARotated
		desc = fmt.Sprintf("rotated the private CA in one step: root %s replaced by %s for names %s, compromised=%t; every client must trust the new root",
			fp(pl.Current), fp(pl.New), privateca.NamesString(pl.New.Names), kind == privateca.RotateCompromised)
		if pl.Pending != nil {
			desc += fmt.Sprintf("; the staged root %s was deleted", fp(pl.Pending))
		}
	}
	if err := runAuditedAdminAction(a.cfg, event, desc, func() error { return rotationError(pl.Commit(ctx, a.deps())) }); err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	if pl.New.RootKeyExportPath != "" {
		p("  Root key        exported, encrypted, to %s: keep it offline, off this box", pl.New.RootKeyExportPath)
	} else {
		p("  Root key        discarded (root_key: discard)")
	}
	login := privateca.LoginCommand(a.serverURL(pl.New.Names), fp(pl.New))
	if kind == privateca.RotateStage {
		p("The server still serves the current CA %s: no client loses access.", fp(pl.Current))
		p("Next:")
		p("  1. Trust the new root on every client next to the current one: `keyorix-server admin tls status --ca-pem > ca.pem` now holds both, and `keyorix-server admin tls status` prints the per-system commands.")
		p("  2. Stop the server, run `keyorix-server admin tls rotate-ca --activate --confirm`, start it.")
		p("  3. Then on every CLI (there is no trust-on-first-use): %s", login)
		return nil
	}
	p("The server serves the new CA %s from its next start; the old CA %s and its issuer key were deleted.", fp(pl.New), fp(pl.Current))
	if kind == privateca.RotateCompromised {
		p("Remove the old root %s from every client trust store now: it is no longer published.", fp(pl.Current))
	}
	p("Every client must trust the new root before it can connect. On every CLI: %s", login)
	return nil
}

// activateRotation switches to the staged CA (fail closed) and writes its names
// into server.certificates.names when they differ.
func activateRotation(cmd *cobra.Command, a *tlsAdmin) error {
	ctx := cmd.Context()
	pl, err := privateca.PlanActivation(ctx, a.deps())
	if err != nil {
		return err
	}
	desc := fmt.Sprintf("rotated the private CA: root %s replaced by the staged root %s for names %s, compromised=false; the old CA's issuer key was deleted",
		fp(pl.Current), fp(pl.New), privateca.NamesString(pl.New.Names))
	if err := runAuditedAdminAction(a.cfg, eventTLSCARotated, desc, func() error { return pl.Commit(ctx, a.deps()) }); err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }
	if !sameNames(a.cfg.Server.Certificates.Names, pl.New.Names) {
		path := config.ResolvedPath(configPathFlag)
		if err := config.SaveFields(path, map[string]any{"server.certificates.names": pl.New.Names}); err != nil {
			return fmt.Errorf("the CA was rotated, but server.certificates.names in %s could not be updated, and the server refuses to start until it lists exactly: %s: %w",
				path, strings.Join(pl.New.Names, ", "), err)
		}
		p("server.certificates.names in %s now lists the new CA's names: %s", path, strings.Join(pl.New.Names, ", "))
	}
	p("The server serves the new CA from its next start (a server certificate from the new issuer was test-issued and verifies for every name).")
	p("Retired root %s: its issuer key was deleted. Remove it from client trust stores once every client trusts the new root.", fp(pl.Current))
	p("On every CLI (there is no trust-on-first-use): %s", privateca.LoginCommand(a.serverURL(pl.New.Names), fp(pl.New)))
	return nil
}

func sameNames(a, b []string) bool {
	na, errA := localca.ParseNames(a)
	nb, errB := localca.ParseNames(b)
	return errA == nil && errB == nil && strings.Join(na.All(), "\n") == strings.Join(nb.All(), "\n")
}

// rotationError words an export refusal with what to set for a new root.
func rotationError(err error) error {
	if err == nil || !privateca.IsExportError(err) {
		return err
	}
	return fmt.Errorf("nothing was changed: the new root's key is exported, encrypted, to a new file, and it cannot be: %v. "+
		"Name a new file on removable media with --root-key-export-path, and give the passphrase in %s (or %s) or root_key_passphrase_file; or set root_key: discard",
		err, privateca.PassphraseEnv, privateca.PassphraseFileEnv)
}
