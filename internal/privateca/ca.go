// Package privateca wires the pure localca package (ADR-126 PR-2) into the
// server (PR-4): the encrypted tls_ca row, its creation exactly once under a
// lock, the root-key export, the in-memory renewing certificate source, the
// audit events and the start-up banner.
//
// Fail closed (ADR-126 2.14): without a passphrase source or export path in
// export mode, with an export that cannot be written and read back, with a CA
// row that cannot be read or decrypted, or with names outside the CA's
// constraints, no CA is created or used and the server refuses to start.
package privateca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/localca"
)

// CARow is the one tls_ca row: public certificates and the issuer key sealed
// under the DEK. It never holds the root key or a leaf key.
type CARow struct {
	ID                string
	RootCertDER       []byte
	IssuerCertDER     []byte
	IssuerKeySealed   []byte
	Names             []string
	RootKeyMode       string
	RootKeyExportPath string
	CreatedAt         time.Time
	// CreatedAudited is set once the tls.ca_created record is committed; a start
	// that finds it unset writes the record before using the CA.
	CreatedAudited bool
}

// ActiveID is the id of the CA in use. A staged rotation adds PendingID
// (rotate.go); no other row ids exist.
const ActiveID = "active"

// Store persists the CA row. WithCreationLock runs fn holding a lock shared by
// every replica on the database (and every process on a SQLite file), so two
// starts cannot both create a CA. InsertIfAbsent must not overwrite an
// existing row (INSERT ... ON CONFLICT DO NOTHING); the caller reads back.
type Store interface {
	WithCreationLock(ctx context.Context, fn func(ctx context.Context) error) error
	Load(ctx context.Context, id string) (*CARow, error) // (nil, nil) when absent
	InsertIfAbsent(ctx context.Context, r *CARow) error
	MarkCreatedAudited(ctx context.Context, id string) error
}

// CACreated is the content of the tls.ca_created audit record (ADR-126 2.13).
type CACreated struct {
	RootFingerprint   string
	IssuerFingerprint string
	Names             []string
	CALifetime        time.Duration
	LeafLifetime      time.Duration
	RootKeyMode       string
}

// Auditor records the private-ca events; every write that gates serving
// returns an error.
type Auditor interface {
	LeafAuditor
	AuditTLSCACreated(ctx context.Context, e CACreated) error
}

// aad binds a sealed issuer key to its row and its certificates: a sealed key
// copied into another row, or next to other certificates, does not open.
func aad(r *CARow) []byte {
	return encryption.TLSCAIssuerKeyAAD(r.ID, r.RootCertDER, r.IssuerCertDER)
}

// Deps is what Open needs from the server.
type Deps struct {
	Store     Store
	Sealer    localca.Sealer // nil when storage encryption is off: refused
	Audit     Auditor
	BuildDate string
	Replica   string
	// DataDirs are the server's own directories; the export may not be inside one.
	DataDirs []string
	Now      func() time.Time
	Logf     func(string, ...any)
}

// Opened is the CA ready to serve.
type Opened struct {
	Source  *Source
	Status  Status
	Created bool
	// RootDER is the root certificate of the row Open verified (not a re-read).
	RootDER []byte
	// PublishedDER is what export_ca_file holds: RootDER and, while a rotation
	// is staged, the next CA's root.
	PublishedDER [][]byte
}

// Open loads the CA, creating it on the first start, and issues the first leaf.
func Open(ctx context.Context, cfg *config.Config, d Deps) (*Opened, error) {
	cc := cfg.Server.Certificates
	if cc.Source != config.CertSourcePrivateCA {
		return nil, errors.New("private CA: server.certificates.source is not private-ca")
	}
	if d.Sealer == nil {
		return nil, errors.New("server.certificates.source is private-ca, but storage encryption is off: the CA's issuer key is stored encrypted under the data encryption key, so turn storage.encryption on (and run `keyorix-server admin encryption init`)")
	}
	leafLife, renewBefore, caLife, err := cc.PrivateCA.Lifetimes()
	if err != nil {
		return nil, err
	}
	var rec *CARow
	var iss *localca.Issuer
	created := false
	err = d.Store.WithCreationLock(ctx, func(ctx context.Context) error {
		r, err := d.Store.Load(ctx, ActiveID)
		if err != nil {
			return fmt.Errorf("the private CA row could not be read: %w", err)
		}
		if r == nil {
			if r, err = create(ctx, cfg, d, caLife); err != nil {
				return err
			}
			created = true
		}
		// Verify the row (key opens under the DEK with its AAD, names inside the
		// constraints) before anything is audited about it: a tampered row is
		// refused without a tls.ca_created record.
		i, err := localca.OpenIssuer(d.Sealer, r.IssuerKeySealed, aad(r), r.IssuerCertDER, r.RootCertDER,
			localca.VerifyOptions{Names: cc.Names, Now: d.Now, BuildDate: d.BuildDate})
		if err != nil {
			return openError(err, r, d.Now)
		}
		if !r.CreatedAudited {
			// At least once: the record is written before the CA is used, and a
			// start that crashed between commit and audit writes it now.
			if err := d.Audit.AuditTLSCACreated(ctx, caCreated(r, caLife, leafLife)); err != nil {
				return fmt.Errorf("the tls.ca_created audit record could not be written, so the private CA is not used: %w", err)
			}
			if err := d.Store.MarkCreatedAudited(ctx, r.ID); err != nil {
				return fmt.Errorf("the private CA row could not be updated after its audit record: %w", err)
			}
		}
		rec, iss = r, i
		return nil
	})
	if err != nil {
		return nil, err
	}
	src, err := NewSource(ctx, SourceParams{
		Issuer: iss, Audit: d.Audit, LeafLife: leafLife, RenewBefore: renewBefore,
		BuildDate: d.BuildDate, Replica: d.Replica, Now: d.Now, Logf: d.Logf,
	})
	if err != nil {
		if e := expiredError(err, rec, d.Now); e != nil {
			return nil, e
		}
		return nil, fmt.Errorf("private CA: the first server certificate could not be issued: %w", err)
	}
	st, err := StatusOf(rec)
	if err != nil {
		return nil, err
	}
	st.ExportCAFile = cc.PrivateCA.ExportCAFile
	pub := [][]byte{append([]byte(nil), rec.RootCertDER...)}
	pen, err := d.Store.Load(ctx, PendingID)
	if err != nil {
		return nil, fmt.Errorf("the staged private CA row could not be read: %w", err)
	}
	if pen != nil {
		// A staged root goes into export_ca_file and the banner tells operators
		// to trust it, so it is authenticated like the active row first: a row
		// written without the DEK is refused, never published.
		if _, err := localca.OpenIssuer(d.Sealer, pen.IssuerKeySealed, aad(pen), pen.IssuerCertDER, pen.RootCertDER,
			localca.VerifyOptions{Names: pen.Names, Now: d.Now, BuildDate: d.BuildDate}); err != nil {
			return nil, fmt.Errorf("the staged private CA row cannot be used (wrong data encryption key, or the tls_ca row was changed), so its root is not published and the server does not start: cancel it with `keyorix-server admin tls rotate-ca --cancel --confirm` or restore the database: %w", err)
		}
		pub = append(pub, append([]byte(nil), pen.RootCertDER...))
		st.PendingFingerprint, st.PendingNames = localca.Fingerprint(pen.RootCertDER), pen.Names
	}
	return &Opened{Source: src, Status: st, Created: created, RootDER: pub[0], PublishedDER: pub}, nil
}

// expiredError wraps err with the dated expiry notice when the CA of r has
// reached its end at now (nil = time.Now), and is nil otherwise: a server that
// refuses to start because its CA ended says so, with the date, whichever check
// refused first (ADR-126 2.3).
func expiredError(err error, r *CARow, now func() time.Time) error {
	if now == nil {
		now = time.Now
	}
	t := now()
	end, eerr := CAEnd(r.RootCertDER, r.IssuerCertDER)
	if eerr != nil || t.Before(end) {
		return nil
	}
	return fmt.Errorf("%s: %w", ExpiryNotice(end, t), err)
}

// openError words a stored CA that cannot be used.
func openError(err error, r *CARow, now func() time.Time) error {
	if e := expiredError(err, r, now); e != nil {
		return e
	}
	switch {
	case localca.IsProblem(err, localca.ProblemOpenFailed):
		return fmt.Errorf("the private CA's issuer key could not be decrypted (wrong data encryption key, or the tls_ca row was changed): the server does not start in private-ca mode. Restore the matching keys or database: %w", err)
	case localca.IsProblem(err, localca.ProblemNameOutsideCA), localca.IsProblem(err, localca.ProblemNameNotConfigured),
		localca.IsProblem(err, localca.ProblemIssuerInvalid):
		return fmt.Errorf("server.certificates.names no longer match the private CA's names: a CA covers only the names it was created for, so a new name needs a new CA (`keyorix-server admin tls names add|remove` stages one, `keyorix-server admin tls rotate-ca --activate` switches to it and writes the names), or restore the previous names: %w", err)
	}
	return fmt.Errorf("the stored private CA cannot be used: %w", err)
}

// create makes a new CA, exports or discards its root key, seals the issuer key
// and inserts the row. Called only under the creation lock with no row present.
func create(ctx context.Context, cfg *config.Config, d Deps, caLife time.Duration) (*CARow, error) {
	p, err := prepareCA(cfg.Server.Certificates.PrivateCA, cfg.Server.Certificates.Names, ActiveID, d, caLife)
	if err != nil {
		if errors.Is(err, errExport) {
			return nil, exportRefusal(err)
		}
		return nil, err
	}
	defer p.wipe()
	if err := p.writeExport(); err != nil {
		return nil, exportRefusal(err)
	}
	r := p.row
	// From here on the row may be committed even when a call reports an error
	// (a lost commit acknowledgement, a failed read-back): the export is then
	// the only copy of this CA's root key and is kept. The next start either
	// finds the row and uses it, or refuses on the existing export file.
	if err := d.Store.InsertIfAbsent(ctx, r); err != nil {
		return nil, keptExport(r, fmt.Errorf("the private CA row could not be written: %w", err))
	}
	back, err := d.Store.Load(ctx, ActiveID)
	if err == nil && back == nil {
		err = errors.New("no row")
	}
	if err != nil {
		return nil, keptExport(r, fmt.Errorf("the private CA row could not be read back after writing it: %w", err))
	}
	if localca.Fingerprint(back.RootCertDER) != localca.Fingerprint(r.RootCertDER) {
		// Another process won despite the lock: use its CA, and our export is
		// for a CA that does not exist.
		return back, undoExport(r, nil)
	}
	return back, nil
}

// errExport marks a prepareCA failure about the root-key export (path,
// passphrase): the caller words what to set.
var errExport = errors.New("root-key export")

// prepared is a new CA built in memory with its issuer key sealed for row id:
// nothing is written anywhere yet. writeExport, then the row's insert, commit it.
type prepared struct {
	row        *CARow
	export     []byte // the encrypted root key; nil in discard mode
	passphrase localca.Secret
	issuer     *localca.Issuer
}

func (p *prepared) wipe() { clear(p.passphrase) }

// writeExport writes the root-key export (export mode), reads it back and checks
// it; on failure the file is gone and nothing may be committed.
func (p *prepared) writeExport() error {
	if p.export == nil {
		return nil
	}
	return writeExport(p.row.RootKeyExportPath, p.export, p.passphrase, p.row.RootCertDER)
}

// prepareCA creates a root and issuer for names in memory (root key exported to
// a blob or discarded per pc.RootKey, then wiped) and seals the issuer key for
// row id. Errors about the export path or passphrase wrap errExport.
func prepareCA(pc config.PrivateCAConfig, names []string, id string, d Deps, caLife time.Duration) (*prepared, error) {
	mode, err := localca.ParseRootKeyMode(pc.RootKey)
	if err != nil {
		return nil, err
	}
	params := localca.CAParams{Names: names, Lifetime: caLife, Mode: mode, Clock: d.Now, BuildDate: d.BuildDate}
	if mode == localca.RootKeyExport {
		if err := checkExportPath(pc.RootKeyExportPath, d.DataDirs); err != nil {
			return nil, fmt.Errorf("%w: %w", errExport, err)
		}
		pass, err := readPassphrase(pc)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errExport, err)
		}
		params.Passphrase = pass
	}
	p := &prepared{passphrase: params.Passphrase}
	ca, err := localca.CreateCA(params)
	if localca.IsProblem(err, localca.ProblemPassphraseTooShort) {
		p.wipe()
		return nil, fmt.Errorf("%w: %w", errExport, err)
	}
	if err != nil {
		p.wipe()
		return nil, fmt.Errorf("the private CA could not be created: %w", err)
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	r := &CARow{
		ID: id, RootCertDER: ca.RootCertDER, IssuerCertDER: ca.IssuerCertDER,
		Names: append([]string(nil), names...), RootKeyMode: mode.String(),
		CreatedAt: now().UTC(),
	}
	if mode == localca.RootKeyExport {
		r.RootKeyExportPath = pc.RootKeyExportPath
	}
	if r.IssuerKeySealed, err = ca.Issuer.Seal(d.Sealer, aad(r)); err != nil {
		p.wipe()
		return nil, fmt.Errorf("the private CA's issuer key could not be encrypted: %w", err)
	}
	p.row, p.export, p.issuer = r, ca.RootKeyExport, ca.Issuer
	return p, nil
}

func removeQuiet(path string) { _ = os.Remove(path) }

// keptExport words a failure after the insert was attempted: the export file is
// kept, because the row may exist and the file is then its only root-key copy.
func keptExport(r *CARow, err error) error {
	if r.RootKeyExportPath == "" {
		return err
	}
	return fmt.Errorf("%w; the root-key export %s is kept: if the next start says the CA exists, keep the file offline; if it refuses because the file exists, no CA was stored and the file can be deleted", err, r.RootKeyExportPath)
}

// undoExport removes this attempt's export file (a root key for a CA that was
// never committed) and returns err.
func undoExport(r *CARow, err error) error {
	if r.RootKeyExportPath != "" {
		removeQuiet(r.RootKeyExportPath)
	}
	return err
}

func exportRefusal(err error) error {
	return fmt.Errorf("server.certificates.source is private-ca with root_key: export, so the first start writes the CA's root key, encrypted, to removable media, and it cannot: %v. "+
		"Set server.certificates.private_ca.root_key_export_path to a file on removable media, and the passphrase in %s (or a file named by %s) or in a 0600 file named by root_key_passphrase_file; "+
		"or set root_key: discard to keep no root key at all. The CA is not created and the server does not start until then", err, PassphraseEnv, PassphraseFileEnv)
}

func caCreated(r *CARow, caLife, leafLife time.Duration) CACreated {
	return CACreated{
		RootFingerprint: localca.Fingerprint(r.RootCertDER), IssuerFingerprint: localca.Fingerprint(r.IssuerCertDER),
		Names: r.Names, CALifetime: caLife, LeafLifetime: leafLife, RootKeyMode: r.RootKeyMode,
	}
}

// StatusOf reads the public part of a row; it decrypts nothing, so `admin tls
// status` works offline without the keys.
func StatusOf(r *CARow) (Status, error) {
	root, err := x509.ParseCertificate(r.RootCertDER)
	if err != nil {
		return Status{}, fmt.Errorf("the private CA's root certificate in the database is damaged: %w", err)
	}
	return Status{
		Names: r.Names, RootFingerprint: localca.Fingerprint(r.RootCertDER), IssuerFingerprint: localca.Fingerprint(r.IssuerCertDER),
		RootKeyMode: r.RootKeyMode, RootKeyExportPath: r.RootKeyExportPath, RootNotAfter: root.NotAfter, CreatedAt: r.CreatedAt,
	}, nil
}

// NamesString is the names joined for logs and audit descriptions.
func NamesString(n []string) string { return strings.Join(n, ", ") }
