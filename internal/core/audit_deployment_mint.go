package core

// Minting the deployment id (DEPLOYBIND-3, #5291, ADR-127): the step that
// moves an install from the v1/v2 artifact forms to v3.
//
// When: on the first server start after the upgrade (BindAuditDeployment,
// called by the server's core wiring), never by an admin step. Every later
// start, every replica and every offline admin command only adopts the stored
// id (loadAuditSeals, adoptAuditDeploymentID).
//
// What, in ONE transaction:
//
//  1. the audit_deployment_id row, insert-if-absent (INSERT ... ON CONFLICT
//     DO NOTHING; a second replica's insert affects no row and the whole
//     transaction is rolled back, never caught as a unique violation);
//  2. the in-chain marker system.audit_deployment_bound naming the id;
//  3. with a checkpoint key: a fresh checkpoint and high-water mark signed
//     under the id (the same checks as every checkpoint write), the
//     authenticated retention anchor re-signed under the id (a compare-and-set
//     against the value read before; a purge that moved it meanwhile makes the
//     mint retry, errAuditDeploymentAnchorMoved), and the stored
//     verification state re-saved under the id and the new checkpoint.
//
// After step 2 the offline verifier holds every newest artifact to its v3 form
// and reads a v2 one as a downgrade, so all of them change in the same commit:
// a failure at any step leaves the install fully unbound (v2), as before the
// upgrade, and the next start mints again.
//
// Replicas: the mint runs under WithAuditCheckpointLock (an advisory lock
// across replicas on PostgreSQL) and the row insert is conditional, so two
// replicas starting together mint one id: the loser's transaction writes
// nothing and it reads the winner's id back.
//
// Minting re-signs artifacts, so it refuses (logs, stays v2, retries on the
// next start) whenever one of them does not authenticate now: a chain that
// does not verify, a tampered high-water mark, an untrusted seal record or a
// rejected verification state. Re-signing those would launder the tamper into
// a valid v3 artifact.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// errAuditDeploymentMintLost: another replica stored an id first; this
// transaction wrote nothing.
var errAuditDeploymentMintLost = errors.New("another replica minted the audit deployment id first")

// errAuditDeploymentAnchorMoved: a retention purge stored a new retention
// anchor after the mint read it; the transaction wrote nothing and the mint
// is retried (auditDeploymentMintAttempts) over the new anchor.
var errAuditDeploymentAnchorMoved = errors.New("a retention purge moved the retention anchor during the binding")

// auditDeploymentMintAttempts bounds the retries of a mint that lost its
// retention anchor to a purge; past it the mint refuses and the next start
// tries again.
const auditDeploymentMintAttempts = 3

// AuditDeploymentBinding reports what BindAuditDeployment found or did.
type AuditDeploymentBinding struct {
	// Fingerprint names the bound id (auditDeploymentFingerprint), "" when the
	// install stays unbound.
	Fingerprint string
	// Minted: this call wrote the id, the marker and the re-signed artifacts.
	Minted bool
	// Refused is why the install stays unbound ("" when bound).
	Refused string
}

// newAuditDeploymentID returns a fresh id: 32 hex digits of crypto/rand.
func newAuditDeploymentID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// adoptAuditDeploymentID reads the audit_deployment_id row and binds this
// process to it. It returns a problem (the seal binding is then untrusted)
// for a malformed row or one naming another id than the process is bound to.
// An unbound process first holds the row to the newest in-chain binding
// marker (auditDeploymentMarkerProblem), so a row replaced before this
// process's first adoption is caught as well. A missing row never unbinds a
// bound process: the offline verifier reports the missing row of a bound
// trail.
func (c *KeyorixCore) adoptAuditDeploymentID(ctx context.Context) (string, error) {
	row, found, err := c.storage.GetSystemMetadata(ctx, auditDeploymentIDKey)
	if err != nil || !found {
		return "", err
	}
	if !validAuditDeploymentID(row) {
		return "the audit_deployment_id row is malformed", nil
	}
	c.auditSealMu.Lock()
	unbound := c.auditDeploymentID == ""
	c.auditSealMu.Unlock()
	if unbound {
		if problem, err := c.auditDeploymentMarkerProblem(ctx, row); err != nil || problem != "" {
			return problem, err
		}
	}
	c.auditSealMu.Lock()
	defer c.auditSealMu.Unlock()
	switch c.auditDeploymentID {
	case "":
		c.auditDeploymentID = row
	case row:
	default:
		return fmt.Sprintf("the audit_deployment_id row names deployment %s, but this server is bound to %s (the row was replaced)",
			auditDeploymentFingerprint(row), auditDeploymentFingerprint(c.auditDeploymentID)), nil
	}
	return "", nil
}

// auditDeploymentMarkerReadLimit bounds the marker read; an install writes one
// marker per mint, so a page this size holds every marker of a real trail.
const auditDeploymentMarkerReadLimit = 100

// auditDeploymentMarkerProblem compares row with the id the newest in-chain
// binding marker (the highest event id, as the offline verifier reads it)
// names. It returns a problem when the marker names another id or none. No
// marker (a retention purge removed it, or a row written outside the mint)
// leaves nothing to compare: the row is adopted as before, and the offline
// verifier holds the artifacts to it.
func (c *KeyorixCore) auditDeploymentMarkerProblem(ctx context.Context, row string) (string, error) {
	evt := auditDeploymentBoundEvent
	markers, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{Action: &evt, PageSize: auditDeploymentMarkerReadLimit, Count: storage.AuditCountNone})
	if err != nil {
		return "", fmt.Errorf("read the deployment binding marker: %w", err)
	}
	var newest *models.AuditEvent
	for _, m := range markers {
		if newest == nil || m.ID > newest.ID {
			newest = m
		}
	}
	if newest == nil {
		return "", nil
	}
	named, ok := auditDeploymentFromMarker(newest.Description)
	if !ok {
		return fmt.Sprintf("audit event #%d, the deployment binding marker, names no readable deployment id", newest.ID), nil
	}
	if named != row {
		return fmt.Sprintf("the audit_deployment_id row names deployment %s, but the binding marker (audit event #%d) names %s (the row was replaced)",
			auditDeploymentFingerprint(row), newest.ID, auditDeploymentFingerprint(named)), nil
	}
	return "", nil
}

// auditDeploymentFromMarker reads the id back from a marker description
// (auditDeploymentBoundText), as internal/auditverify.deploymentFromMarker
// does: the last "(deployment <id>)" at the end of the text.
func auditDeploymentFromMarker(desc string) (string, bool) {
	const open = "(deployment "
	rest, ok := strings.CutSuffix(desc, ")")
	if !ok {
		return "", false
	}
	_, id, ok := strings.CutLast(rest, open)
	if !ok {
		return "", false
	}
	return id, validAuditDeploymentID(id)
}

// adoptAuditDeploymentIDInto adopts the stored id, recording its problem as
// the seal set's (when it has none yet).
func (c *KeyorixCore) adoptAuditDeploymentIDInto(ctx context.Context, set *auditSealSet) error {
	problem, err := c.adoptAuditDeploymentID(ctx)
	if err == nil && problem != "" && set.problem == "" {
		set.problem = problem
	}
	return err
}

// setAuditDeploymentID sets the process's id; mint only.
func (c *KeyorixCore) setAuditDeploymentID(id string) {
	c.auditSealMu.Lock()
	c.auditDeploymentID = id
	c.auditSealMu.Unlock()
}

// sealBindingUnder is sealBinding carrying deployment id dep instead of this
// process's: the mint signs under the id it has not committed yet, which no
// other signer may see before the commit.
func (c *KeyorixCore) sealBindingUnder(dep string) auditSealBinding {
	c.auditSealMu.Lock()
	defer c.auditSealMu.Unlock()
	b := c.auditSealBind
	if b.N >= 0 {
		b.DeploymentID = dep
	}
	return b
}

// AuditDeploymentFingerprint names the id this process is bound to
// (auditDeploymentFingerprint), "" when unbound.
func (c *KeyorixCore) AuditDeploymentFingerprint() string {
	c.auditSealMu.Lock()
	defer c.auditSealMu.Unlock()
	if c.auditDeploymentID == "" {
		return ""
	}
	return auditDeploymentFingerprint(c.auditDeploymentID)
}

func (c *KeyorixCore) deploymentMintHook(step string) error {
	if c.auditDeploymentMintHook == nil {
		return nil
	}
	return c.auditDeploymentMintHook(step)
}

// deploymentMintCommittedHook is the post-commit step of the hook, kept apart
// from deploymentMintHook (whose other steps run before the commit and must
// fail the mint) so the INV-CORE-34 call-site guard sees only this one as a
// best-effort post-commit function, called under besteffort.Run.
func (c *KeyorixCore) deploymentMintCommittedHook() error {
	return c.deploymentMintHook("committed")
}

// BindAuditDeployment binds this process to the install's deployment id,
// minting it (see the file comment) when the install has none. Call it once at
// start-up, after the checkpoint key is set and before the server serves. Only
// a storage failure is an error; a refused mint is reported in Refused and
// leaves the install unbound.
func (c *KeyorixCore) BindAuditDeployment(ctx context.Context) (*AuditDeploymentBinding, error) {
	res := &AuditDeploymentBinding{}
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		set, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if err := c.adoptAuditDeploymentIDInto(ctx, set); err != nil {
			return err
		}
		if fp := c.AuditDeploymentFingerprint(); fp != "" {
			res.Fingerprint = fp
			return nil
		}
		if set.problem != "" {
			res.Refused = "the audit seal record cannot be trusted: " + set.problem
			return nil
		}
		refused, err := c.mintAuditDeploymentLocked(ctx, res)
		for attempt := 1; errors.Is(err, errAuditDeploymentAnchorMoved); attempt++ {
			if attempt == auditDeploymentMintAttempts {
				refused, err = fmt.Sprintf("%v in each of %d attempts", errAuditDeploymentAnchorMoved, attempt), nil
				break
			}
			log.Printf("audit deployment binding: %v; binding again over the new anchor", errAuditDeploymentAnchorMoved)
			refused, err = c.mintAuditDeploymentLocked(ctx, res)
		}
		if res.Fingerprint == "" {
			// Another replica may have stored an id meanwhile (on SQLite the
			// lock is per process): adopt it rather than fail.
			if fp, aerr := c.adoptAfterLostMint(ctx); aerr == nil && fp != "" {
				res.Fingerprint = fp
				return nil
			}
		}
		res.Refused = refused
		return err
	})
	if err != nil {
		return nil, err
	}
	if res.Refused != "" {
		log.Printf("SECURITY: the audit trail was not bound to a deployment id; it keeps the pre-binding artifact forms and binding is retried on the next start: %s", res.Refused)
	}
	return res, nil
}

// adoptAfterLostMint reloads the seal record, adopting the stored id, after a
// mint that did not bind this process; "" when the row holds no usable id.
func (c *KeyorixCore) adoptAfterLostMint(ctx context.Context) (string, error) {
	c.setAuditDeploymentID("")
	set, err := c.loadAuditSeals(ctx)
	if err == nil {
		err = c.adoptAuditDeploymentIDInto(ctx, set)
	}
	if err != nil || set.problem != "" {
		return "", err
	}
	return c.AuditDeploymentFingerprint(), nil
}

// mintAuditDeploymentLocked is BindAuditDeployment's write under the lock.
func (c *KeyorixCore) mintAuditDeploymentLocked(ctx context.Context, res *AuditDeploymentBinding) (refused string, err error) {
	keyed := c.AuditCheckpointsAvailable()
	var cp *models.AuditCheckpoint
	var anchor *storage.AuditChainAnchor
	var st *auditVerifyState
	// The stored anchor as read before the candidate authenticates it: the
	// re-signed anchor replaces exactly this value (a compare-and-set), so a
	// retention purge that stores a newer one meanwhile (it does not take the
	// checkpoint lock) is never overwritten with the older anchor.
	var anchorRaw string
	var anchorFound bool
	if keyed {
		if anchorRaw, anchorFound, err = c.storage.GetSystemMetadata(ctx, auditRetentionAnchorKey); err != nil {
			return "", err
		}
		// Everything is authenticated under the unbound (v2) binding first.
		if cp, anchor, err = c.auditCheckpointCandidate(ctx); err != nil {
			if errors.Is(err, ErrAuditCheckpointRefused) {
				return err.Error(), nil
			}
			return "", err
		}
		var rejected *auditVerifyRejection
		if st, rejected, err = c.loadAuditVerifyStateForWrite(ctx); err != nil {
			return "", err
		}
		if rejected != nil {
			return "the audit verification state cannot be trusted: " + rejected.Reason, nil
		}
		if st.detected != nil {
			// A gap not yet recorded: the verification tick records it first.
			return "the audit verification state cannot be continued: " + st.detected.Reason, nil
		}
		if !st.stored.found {
			st = nil // nothing saved before binding, nothing to re-save
		}
	}

	// Tests interleave a retention purge here, between the reads above and
	// the transaction below.
	if err := c.deploymentMintHook("read"); err != nil {
		return "", err
	}
	id, err := newAuditDeploymentID()
	if err != nil {
		return "", err
	}
	// Every artifact the mint writes is v3 under id, signed under it
	// explicitly: the process takes id only once the transaction committed (or
	// a lost acknowledgement is proven to have hidden a commit). Until then
	// every other signer in this process (a retention purge, which does not
	// take the checkpoint lock) still signs unbound, so nothing is ever signed
	// under an id that rolls back. auditSealMu is held from the transaction's
	// last statement until the process takes id or stays unbound, so a reader
	// or signer of the binding (sealBinding) that runs while the commit is in
	// flight waits for its outcome: a purge the marker append held back on
	// PostgreSQL authenticates and signs the anchor under the id that
	// committed, never the binding before it.
	holding := false
	settle := func(committed bool) {
		if !holding {
			if committed {
				c.setAuditDeploymentID(id)
			}
			return
		}
		if committed {
			c.auditDeploymentID = id
		}
		holding = false
		c.auditSealMu.Unlock()
	}
	defer settle(false)
	if st != nil {
		if err := c.prepareAuditVerifyStateSave(ctx, st); err != nil {
			return "", err
		}
		st.DeploymentID = id
	}
	// Read the binding only after prepareAuditVerifyStateSave's loadAuditSeals:
	// if that reload found the seal record untrusted, every signature below
	// refuses (ErrAuditSealsUntrusted) instead of binding under the list
	// authenticated before it.
	bind := c.sealBindingUnder(id)
	marker := buildAuditEvent(ctx, auditDeploymentBoundEvent, nil, nil, nil, "", auditDeploymentBoundText(id), "")
	marker.EventTime = c.now()
	write := func(tx storage.Storage) error {
		swapped, err := tx.CompareAndSetSystemMetadata(ctx, auditDeploymentIDKey, "", false, id)
		if err != nil {
			return fmt.Errorf("store the audit deployment id: %w", err)
		}
		if !swapped {
			return errAuditDeploymentMintLost
		}
		if err := c.deploymentMintHook("row"); err != nil {
			return err
		}
		// audit-direct-ok: the server's start-up writes this system marker before any request
		// exists, so no machine identity can be the actor.
		if err := tx.LogAuditEvent(ctx, marker); err != nil {
			return fmt.Errorf("append the deployment binding marker: %w", err)
		}
		if err := c.deploymentMintHook("marker"); err != nil {
			return err
		}
		if keyed && anchor == nil {
			// No anchor to re-sign: the row must still be as read, or a first
			// purge stored an unbound anchor meanwhile and the mint binds again
			// over it. On PostgreSQL the marker append above holds the lock the
			// purge takes, so this read is ordered against it.
			cur, found, err := tx.GetSystemMetadata(ctx, auditRetentionAnchorKey)
			if err != nil {
				return fmt.Errorf("re-read the retention anchor: %w", err)
			}
			if found != anchorFound || cur != anchorRaw {
				return errAuditDeploymentAnchorMoved
			}
		}
		if anchor != nil {
			val := c.signedAuditRetentionAnchorValueUnder(id, anchor.RowID, anchor.PrevHash, anchor.EntryHash, anchor.PurgedEvents, anchor.PurgedBreak, anchor.PublicationSince)
			swapped, err := tx.CompareAndSetSystemMetadata(ctx, auditRetentionAnchorKey, anchorRaw, anchorFound, val)
			if err != nil {
				return fmt.Errorf("re-sign the retention anchor: %w", err)
			}
			if !swapped {
				return errAuditDeploymentAnchorMoved
			}
			if err := c.deploymentMintHook("anchor"); err != nil {
				return err
			}
		}
		if st != nil {
			// The checkpoint row's id exists only now, inside the transaction.
			st.Bind = auditVerifyBinding{CheckpointID: cp.ID, HighWater: cp.ChainedEvents}
			if err := c.storeAuditVerifyStateOn(ctx, tx, st); err != nil {
				return fmt.Errorf("re-save the verification state: %w", err)
			}
			if err := c.deploymentMintHook("state"); err != nil {
				return err
			}
		}
		if !holding {
			c.auditSealMu.Lock()
			holding = true
		}
		return nil
	}
	if keyed {
		if cp.Signature, err = c.signCheckpointUnder(cp, bind); err != nil {
			return "", err
		}
		err = c.commitAuditCheckpointWith(ctx, cp, bind, write, func() {
			// Tests run a retention purge here, after the commit and before
			// the process takes id; the transaction has committed, so the
			// hook's error is only logged.
			besteffort.Run(ctx, "audit-deployment-mint-committed-hook", func() error {
				return c.deploymentMintCommittedHook()
			})
			settle(true)
		})
	} else if err = c.storage.WithTransaction(ctx, func(tx storage.Storage) error { return write(tx) }); err == nil {
		settle(true)
	}
	if err != nil {
		// A lost acknowledgement may hide a commit: the row decides.
		row, found, rerr := c.storage.GetSystemMetadata(ctx, auditDeploymentIDKey)
		if rerr != nil {
			return "", errors.Join(err, rerr)
		}
		if !found || row != id {
			return "", fmt.Errorf("bind the audit trail to a deployment id: %w", err)
		}
		settle(true)
		log.Printf("audit trail bound to deployment %s (the commit's acknowledgement was lost: %v)", auditDeploymentFingerprint(id), err)
	}
	if st != nil {
		c.bumpAuditVerifyGen(st.Gen)
		c.observeAuditVerifyState(st)
		c.reportAuditVerifyStateEvents(ctx, st, nil, nil)
	}
	res.Fingerprint, res.Minted = auditDeploymentFingerprint(id), true
	log.Printf("audit trail bound to deployment %s (marker audit event #%d)", res.Fingerprint, marker.ID)
	return "", nil
}
