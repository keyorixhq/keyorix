package privateca

// rotate.go: the CA changes behind `keyorix-server admin tls rotate-ca`,
// `reissue-issuer` and `names` (ADR-126 2.3, 2.9, 2.11). Each is planned in
// memory first (new keys generated, the new chain verified for every name, the
// issuer key sealed) and committed in one transaction afterwards, so the admin
// command can write its audit record between the two: an audit outage leaves
// nothing behind.
//
// Row states live in the row id (ADR-126 2.9 "pending, active"), so the tls_ca
// table needs no new column: ActiveID is served, PendingID is a staged rotation
// that clients are told to trust before the switch. A replaced CA's row is
// deleted, and its issuer key with it: no retired issuer key stays on the box.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/localca"
)

// PendingID is the row of a staged rotation: a new root and issuer that are
// published (admin tls status --ca-pem, export_ca_file) but never served.
const PendingID = "pending"

// ErrRowChanged: a row a commit replaces is no longer the one the plan read.
var ErrRowChanged = errors.New("the private CA changed while this command ran (another admin command?): nothing was changed, run it again")

// RotationStore is Store plus the atomic multi-row change the commands need.
type RotationStore interface {
	Store
	// Replace deletes each row of del, only if its id, root and issuer
	// certificates are still the ones given (else ErrRowChanged), and inserts
	// ins, in one transaction: all of it or nothing.
	Replace(ctx context.Context, del, ins []*CARow) error
}

// RotateDeps is what the admin tls commands pass.
type RotateDeps struct {
	Store     RotationStore
	Sealer    localca.Sealer
	BuildDate string
	DataDirs  []string // the root-key export may not be inside one
	Now       func() time.Time
}

func (d RotateDeps) deps() Deps {
	return Deps{Store: d.Store, Sealer: d.Sealer, BuildDate: d.BuildDate, DataDirs: d.DataDirs, Now: d.Now}
}

// RotationKind says what PlanRotation builds.
type RotationKind int

const (
	// RotateStage makes the new CA the pending row: the server keeps serving the
	// current CA, so no client loses access.
	RotateStage RotationKind = iota
	// RotateNow replaces the active CA at once: every client that does not yet
	// trust the new root is locked out.
	RotateNow
	// RotateCompromised is RotateNow after a compromise: a staged CA is deleted
	// as well (its issuer key was on the same box).
	RotateCompromised
)

// Plan is a change built in memory. Nothing is written until Commit.
type Plan struct {
	Kind    RotationKind
	Current *CARow // the active row the plan read (nil only for Cancel)
	Pending *CARow // the pending row it read, or nil
	New     *CARow // the row Commit inserts (nil for Cancel)

	del []*CARow
	p   *prepared // a new CA's export; nil when no root key was created
}

// Wipe drops the passphrase a plan holds. Call it when done.
func (pl *Plan) Wipe() {
	if pl.p != nil {
		pl.p.wipe()
	}
}

// rows reads the active and pending rows; the active one must exist.
func rows(ctx context.Context, s Store) (cur, pen *CARow, err error) {
	if cur, err = s.Load(ctx, ActiveID); err != nil {
		return nil, nil, fmt.Errorf("the private CA row could not be read: %w", err)
	}
	if cur == nil {
		return nil, nil, errors.New("there is no private CA in the database: it is created at the first server start with server.certificates.source: private-ca")
	}
	if pen, err = s.Load(ctx, PendingID); err != nil {
		return nil, nil, fmt.Errorf("the staged private CA row could not be read: %w", err)
	}
	return cur, pen, nil
}

// trialLeaf issues a leaf from iss and drops it: IssueLeaf verifies it for every
// name, so a CA that cannot serve the names is refused before anything changes.
// The leaf the server serves is issued in the server's own memory at its next
// start (its key never leaves the server process).
func trialLeaf(iss *localca.Issuer, d RotateDeps) error {
	if _, err := iss.IssueLeaf(localca.LeafParams{Clock: d.Now, BuildDate: d.BuildDate}); err != nil {
		return fmt.Errorf("the new CA cannot issue a server certificate that verifies for every name: %w", err)
	}
	return nil
}

// PlanRotation builds a new CA for names (root key exported or discarded per
// pc.RootKey, with the same passphrase rules as the first start) and checks
// that it issues a valid server certificate. RotateStage refuses when a
// rotation is already staged; RotateNow refuses as well (activate or cancel
// the staged one first); RotateCompromised deletes it.
func PlanRotation(ctx context.Context, d RotateDeps, kind RotationKind, pc config.PrivateCAConfig, names []string) (*Plan, error) {
	cur, pen, err := rows(ctx, d.Store)
	if err != nil {
		return nil, err
	}
	if pen != nil && kind != RotateCompromised {
		return nil, fmt.Errorf("a CA rotation is already staged (root %s, names %s): activate it with `keyorix-server admin tls rotate-ca --activate --confirm` or cancel it with `--cancel --confirm` first",
			localca.Fingerprint(pen.RootCertDER), NamesString(pen.Names))
	}
	_, _, caLife, err := pc.Lifetimes()
	if err != nil {
		return nil, err
	}
	id := ActiveID
	if kind == RotateStage {
		id = PendingID
	}
	p, err := prepareCA(pc, names, id, d.deps(), caLife)
	if err != nil {
		return nil, err
	}
	if err := trialLeaf(p.issuer, d); err != nil {
		p.wipe()
		return nil, err
	}
	pl := &Plan{Kind: kind, Current: cur, Pending: pen, New: p.row, p: p}
	if kind != RotateStage {
		// The new CA's own creation is covered by the admin command's audit
		// record, written before Commit.
		p.row.CreatedAudited = true
		pl.del = []*CARow{cur}
		if pen != nil {
			pl.del = append(pl.del, pen)
		}
	}
	return pl, nil
}

// PlanActivation switches to the staged CA: its issuer key is opened under the
// DEK, checked against its root and names, and re-sealed for the active row.
// The current CA's row, and its issuer key, are deleted by Commit.
func PlanActivation(ctx context.Context, d RotateDeps) (*Plan, error) {
	cur, pen, err := rows(ctx, d.Store)
	if err != nil {
		return nil, err
	}
	if pen == nil {
		return nil, errors.New("no CA rotation is staged: run `keyorix-server admin tls rotate-ca --confirm` first")
	}
	iss, err := localca.OpenIssuer(d.Sealer, pen.IssuerKeySealed, aad(pen), pen.IssuerCertDER, pen.RootCertDER,
		localca.VerifyOptions{Names: pen.Names, Now: d.Now, BuildDate: d.BuildDate})
	if err != nil {
		return nil, fmt.Errorf("the staged CA cannot be used: %w", err)
	}
	if err := trialLeaf(iss, d); err != nil {
		return nil, err
	}
	nr := *pen
	nr.ID, nr.CreatedAudited = ActiveID, true
	if nr.IssuerKeySealed, err = iss.Seal(d.Sealer, aad(&nr)); err != nil {
		return nil, fmt.Errorf("the staged CA's issuer key could not be encrypted for the active row: %w", err)
	}
	return &Plan{Kind: RotateStage, Current: cur, Pending: pen, New: &nr, del: []*CARow{cur, pen}}, nil
}

// PlanCancel deletes the staged CA (its root was never served).
func PlanCancel(ctx context.Context, d RotateDeps) (*Plan, error) {
	cur, pen, err := rows(ctx, d.Store)
	if err != nil {
		return nil, err
	}
	if pen == nil {
		return nil, errors.New("no CA rotation is staged: there is nothing to cancel")
	}
	return &Plan{Current: cur, Pending: pen, del: []*CARow{pen}}, nil
}

// Commit writes the plan: a new root's export first (read back and checked),
// then the rows in one transaction, then a read-back. A failure before the rows
// were attempted removes the export; one at or after keeps it, because the
// rows may be committed and the file is then the only copy of that root key.
func (pl *Plan) Commit(ctx context.Context, d RotateDeps) error {
	if pl.p != nil {
		if err := pl.p.writeExport(); err != nil {
			return fmt.Errorf("%w: %w", errExport, err)
		}
	}
	var ins []*CARow
	if pl.New != nil {
		ins = []*CARow{pl.New}
	}
	if err := d.Store.Replace(ctx, pl.del, ins); err != nil {
		if pl.p != nil && errors.Is(err, ErrRowChanged) {
			return undoExport(pl.New, err)
		}
		if pl.p != nil {
			return keptExport(pl.New, fmt.Errorf("the private CA rows could not be written: %w", err))
		}
		return fmt.Errorf("the private CA rows could not be written: %w", err)
	}
	if pl.New == nil {
		return nil
	}
	back, err := d.Store.Load(ctx, pl.New.ID)
	if err == nil && (back == nil || !bytes.Equal(back.RootCertDER, pl.New.RootCertDER) || !bytes.Equal(back.IssuerCertDER, pl.New.IssuerCertDER)) {
		err = errors.New("the row read back is not the one written")
	}
	if err != nil {
		if pl.p != nil {
			return keptExport(pl.New, fmt.Errorf("the private CA row could not be read back after writing it: %w", err))
		}
		return fmt.Errorf("the private CA row could not be read back after writing it: %w", err)
	}
	return nil
}

// IsExportError reports whether err is about the root-key export (path or
// passphrase), for wording what to set.
func IsExportError(err error) bool { return errors.Is(err, errExport) }

// PublishedRoots are the root certificates clients should trust now: the
// active CA's and, while a rotation is staged, the next CA's. A replaced CA is
// never published (its row is gone).
func PublishedRoots(ctx context.Context, s Store) ([][]byte, error) {
	cur, pen, err := rows(ctx, s)
	if err != nil {
		return nil, err
	}
	out := [][]byte{append([]byte(nil), cur.RootCertDER...)}
	if pen != nil {
		out = append(out, append([]byte(nil), pen.RootCertDER...))
	}
	return out, nil
}

// LoginCommand is the CLI line that pins a root: there is no trust-on-first-use
// (ADR-126 decision 3), so after a rotation every CLI runs it with the new
// fingerprint.
func LoginCommand(serverURL, fingerprint string) string {
	if serverURL == "" {
		serverURL = "https://<server>:<port>"
	}
	return "keyorix login --server " + serverURL + " --ca-fingerprint " + fingerprint
}
