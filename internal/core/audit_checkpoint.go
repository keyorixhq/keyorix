// audit_checkpoint.go — signed checkpoints over the audit hash chain (ADR-029).
//
// The hash chain alone makes any modification/insertion/deletion of a present
// row detectable, but an unanchored on-box re-walk cannot catch tail-truncation
// or a genesis re-seed: a shorter, self-consistent chain still verifies. A
// checkpoint closes that gap on-box. It records (chained_events, head_id,
// head_hash) and signs them with an HMAC keyed by a KEK-derived key the running
// server holds in memory but the database/DBA does not (see
// encryption.Service.AuditCheckpointKey — derived from the KEK rather than the
// DEK, #502, so a routine DEK rotation does not affect it). Verifying the live
// chain against the latest signed checkpoint then detects a drop below the
// certified length or a rewrite of the certified head — tampering a DB-level
// actor cannot hide without the signing key.
//
// Retention purges (#3257): a checkpoint certifies chained + purged — the live
// chained count plus the cumulative chained rows removed by sanctioned purges,
// as signed into the retention anchor (audit_retention_anchor.go) — and every
// count check here compares that same sum. A sanctioned purge therefore leaves
// the certified count reachable, while any removal the signed anchor does not
// cover still shows as a shortfall. Checkpoints written before any v2 anchor
// existed certified a plain chained count, which is the same number (purged
// was 0 then). The certified head row checks are unchanged.
package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// auditHighWaterKey is the system_metadata key holding the signed audit high-water
// mark — the greatest chained-events count ever certified. Unlike the append-only
// checkpoint rows, this is a SINGLE overwritten row, so an attacker cannot "delete the
// newer ones" to surface an older authentic checkpoint: the high-water always attests
// the maximum reached. Lowering it requires the signing key (forgery-proof); leaving it
// while truncating the chain is caught as a regression; deleting it mid-run is caught by
// the in-memory watermark. See ADR-029.
const auditHighWaterKey = "audit_checkpoint_highwater" // #nosec G101 -- metadata key name, not a credential

// SetAuditCheckpointKey wires the KEK-derived HMAC key (and its own fingerprint,
// used as the "key version") used to sign and verify audit checkpoints. Called at
// startup when encryption is enabled; with no key set, checkpoints are
// unavailable and VerifyAuditChain runs without on-box checkpoint enforcement.
func (c *KeyorixCore) SetAuditCheckpointKey(key []byte, keyVersion string) {
	c.auditCkptKey = key
	c.auditCkptKeyVersion = keyVersion
}

// AuditCheckpointsAvailable reports whether signed checkpoints can be written
// (i.e. a signing key is configured — encryption is enabled).
func (c *KeyorixCore) AuditCheckpointsAvailable() bool {
	return len(c.auditCkptKey) > 0
}

// SeedAuditWatermark loads the persisted high-water mark into the in-memory watermark
// at startup, so anti-rollback survives a process restart. Without this the in-memory
// watermark resets to 0 on every restart, and an attacker who deleted/garbled the
// persistent mark before a restart could then truncate the trail undetected (the
// restart erases the only remaining proof of the certified length). Best-effort: a read
// error or absent/invalid mark leaves the watermark at 0 (and a missing mark while
// checkpoints exist is separately flagged as tamper by enforceAuditHighWater).
func (c *KeyorixCore) SeedAuditWatermark(ctx context.Context) {
	if !c.AuditCheckpointsAvailable() {
		return
	}
	// The mark is signed under the current seal list (audit_seal.go).
	if _, err := c.loadAuditSeals(ctx); err != nil {
		log.Printf("audit high-water: failed to read the audit seal record at startup: %v", err)
		return
	}
	floor, _, _, _, err := c.auditHighWaterFloor(ctx, false)
	if err != nil {
		log.Printf("audit high-water: failed to seed in-memory watermark at startup: %v", err)
		return
	}
	c.bumpWatermark(floor)
	c.readAuditAnchorDir(ctx) // ADR-127 §5.3: the newest published anchor raises it further
}

// checkpointExists reports whether any signed checkpoint row exists — i.e. whether
// checkpointing has ever been initialized for this trail. Once it has, the persistent
// high-water mark must exist too (commitAuditCheckpoint writes it with every
// checkpoint), so a missing/malformed mark alongside an existing checkpoint is tampering.
func (c *KeyorixCore) checkpointExists(ctx context.Context) (bool, error) {
	cp, err := c.storage.LatestAuditCheckpoint(ctx)
	if err != nil {
		return false, err
	}
	return cp != nil, nil
}

// SetCheckpointNotary wires an external notary (RFC 3161 TSA) that anchors each
// freshly-written checkpoint for a forge-proof proof-of-existence (ADR-029).
// Called at startup when audit.checkpoint_notary is enabled; left unset, no
// external anchoring is performed.
func (c *KeyorixCore) SetCheckpointNotary(n ports.TimestampNotary) {
	c.checkpointNotary = n
}

// SetCheckpointAnchorRoots wires the trusted TSA root pool, and the receipt
// verifier that checks tokens against it (internal/notary.VerifyReceipt in
// production — see ports.VerifyReceiptFunc), used to verify stored checkpoint
// anchors. Without it, VerifyCheckpointAnchor fails closed rather than trusting
// an unverifiable token.
func (c *KeyorixCore) SetCheckpointAnchorRoots(roots *x509.CertPool, verify ports.VerifyReceiptFunc) {
	c.checkpointAnchorRoots = roots
	c.checkpointAnchorVerify = verify
}

// CheckpointAnchorVerifiable reports whether a TSA trust root and its verifier
// are configured (SetCheckpointAnchorRoots) — i.e. whether this server is able
// to locally re-verify an external-notary anchor, as opposed to merely having
// recorded one. Anchoring (writing a checkpoint's RFC 3161 receipt) can be
// enabled without a trust root configured (see CheckpointNotaryConfig.CACertPath's
// doc comment) — that is a legitimate, intentional configuration, not a bug —
// but callers reviewing checkpoint records must be able to tell the two states
// apart rather than assuming every recorded AnchorToken was cryptographically
// confirmed. See AuditChainVerification.AnchorTrustRootConfigured, which
// surfaces this on every VerifyAuditChain read.
func (c *KeyorixCore) CheckpointAnchorVerifiable() bool {
	return c.checkpointAnchorRoots != nil && c.checkpointAnchorVerify != nil
}

// anchorCheckpoint best-effort anchors a checkpoint's canonical bytes with the
// configured notary and persists the receipt on the row. A notary/storage failure
// is logged and swallowed: an unanchored checkpoint is still a valid checkpoint,
// and the next write retries — anchoring must never fail checkpointing.
func (c *KeyorixCore) anchorCheckpoint(ctx context.Context, cp *models.AuditCheckpoint) {
	if c.checkpointNotary == nil {
		return
	}
	rec, err := c.checkpointNotary.Anchor(ctx, []byte(c.checkpointCanonical(cp)))
	if err != nil {
		log.Printf("audit checkpoint #%d: external anchor failed (left unanchored): %v", cp.ID, err)
		return
	}
	if err := c.storage.UpdateAuditCheckpointAnchor(ctx, cp.ID, rec.Token, rec.Time, rec.Provider); err != nil {
		log.Printf("audit checkpoint #%d: anchored but failed to persist receipt: %v", cp.ID, err)
		return
	}
	at := rec.Time
	cp.AnchorToken = rec.Token
	cp.AnchoredAt = &at
	cp.AnchorProvider = rec.Provider
}

// VerifyCheckpointAnchor re-verifies a checkpoint's external-notary receipt: it
// confirms the stored RFC 3161 token is valid and bound to this exact checkpoint
// (its canonical bytes), returning the authority-asserted time. ok is false with a
// nil error when the checkpoint carries no anchor (none was configured/succeeded).
func (c *KeyorixCore) VerifyCheckpointAnchor(cp *models.AuditCheckpoint) (anchoredAt time.Time, ok bool, err error) {
	if cp == nil || len(cp.AnchorToken) == 0 {
		return time.Time{}, false, nil
	}
	if c.checkpointAnchorVerify == nil {
		return time.Time{}, true, fmt.Errorf("notary: no TSA trust anchor configured — cannot verify receipt issuer")
	}
	at, err := c.checkpointAnchorVerify(c.checkpointAnchorRoots, []byte(c.checkpointCanonical(cp)), cp.AnchorToken)
	if err != nil {
		return time.Time{}, true, err
	}
	return at, true, nil
}

// WriteAuditCheckpoint verifies the audit chain and, if it is intact, appends a
// fresh signed checkpoint of the current head. It returns (nil, false, nil) when
// checkpoints are unavailable (no signing key / encryption disabled), and an
// error when the chain does not verify — refusing to notarise a tampered state,
// and refusing to re-baseline over a truncation already flagged by an existing
// checkpoint (VerifyAuditChain enforces prior checkpoints).
//
// The whole chain-walk + decide + create sequence runs under
// storage.WithAuditCheckpointLock (#300): it is reachable from three
// unsynchronized triggers — the scheduler tick, the HTTP
// POST /api/v1/audit/checkpoint endpoint, and the gRPC WriteAuditCheckpoint RPC —
// which can land on different replicas (ADR-039 HA). Without a lock, two
// overlapping calls can interleave so the checkpoint that commits with the
// higher DB id ends up certifying FEWER chained events than an earlier-committed
// one, reopening the exact truncation-detection gap ADR-029 exists to close.
func (c *KeyorixCore) WriteAuditCheckpoint(ctx context.Context) (*models.AuditCheckpoint, bool, error) {
	if !c.AuditCheckpointsAvailable() {
		return nil, false, nil
	}
	var newCP *models.AuditCheckpoint
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		cp, werr := c.writeAuditCheckpointLocked(ctx)
		newCP = cp
		return werr
	})
	c.recordAuditWitnessRefusal(ctx)
	if err != nil {
		if errors.Is(err, errAuditSignedStateTruncation) {
			// Record it as a break like the incremental path does (sticky
			// failure, gauge, in-chain event), after the lock is released.
			if uerr := c.updateAuditVerifyState(ctx, func(st *auditVerifyState) *auditVerifyFailure {
				return recordAuditVerifyFailure(st, c.now(), auditFullSourceCheckpoint, nil, err.Error())
			}); uerr != nil {
				log.Printf("SECURITY: audit checkpoint refusal could not be recorded in the verification state: %v", uerr)
			}
		}
		return nil, false, err
	}
	c.writeAuditAnchorMarkerAfterCheckpoint(ctx)
	return newCP, true, nil
}

// errAuditSignedStateTruncation marks a refusal by auditVerifyStateTruncation.
var errAuditSignedStateTruncation = errors.New("the signed audit verification state proves the chain was truncated")

// refuseAuditStateTruncation is the loud refusal of a checkpoint the signed
// verification state proves would certify a truncated chain.
func (c *KeyorixCore) refuseAuditStateTruncation(reason string) error {
	countAuditStateTruncationRefused()
	log.Printf("SECURITY: audit checkpoint refused, the chain was truncated: %s", reason)
	return fmt.Errorf("%w: %w: %s", ErrAuditCheckpointRefused, errAuditSignedStateTruncation, reason)
}

// auditVerifyStateTruncation checks the chain about to be certified (total =
// chained + purged) against the pin the signed verification state proves under
// the current key (signedAuditVerifyPin): the count must reach it and its head
// row must still exist with the certified hash. It returns (reason, true) for a
// truncation. The caller holds WithAuditCheckpointLock, so the pin cannot move
// past the walk that produced total.
//
// This is what stops a relabelled key_version from laundering a truncation
// (RECOVERY-DESIGN-1 F1). A genuine key change (rotate-kek, migrate-provider)
// writes nothing to the database, so the state row is signed under the old key,
// fails here and pins nothing, and the re-baseline proceeds as before. It does
// not help when the actor also garbles or deletes the state row: that is
// indistinguishable from a key change until a key change is itself recorded
// with authentication.
func (c *KeyorixCore) auditVerifyStateTruncation(ctx context.Context, total int64) (string, bool, error) {
	pin, err := c.signedAuditVerifyPin(ctx)
	if err != nil || pin == nil {
		return "", false, err
	}
	if total < pin.Events {
		return fmt.Sprintf("the signed audit verification state, still authentic under the current key, certifies %d events but only %d remain — the latest checkpoint or high-water mark failing its signature is not a key change, because a key change would invalidate that state too",
			pin.Events, total), true, nil
	}
	if pin.HeadID == 0 {
		return "", false, nil
	}
	hash, found, err := c.storage.AuditEntryHashByID(ctx, pin.HeadID)
	if err != nil {
		return "", false, err
	}
	switch {
	case found && hash == pin.HeadHash:
		return "", false, nil
	case found:
		return fmt.Sprintf("audit event #%d hash differs from the head certified by the signed audit verification state, still authentic under the current key (certified head was rewritten)", pin.HeadID), true, nil
	}
	// A sanctioned retention purge may have removed the row: the authenticated
	// anchor's first surviving row is then past it.
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return "", false, fmt.Errorf("failed to load audit chain re-anchor: %w", err)
	}
	if anchor != nil && pin.HeadID < anchor.RowID {
		return "", false, nil
	}
	return fmt.Sprintf("audit event #%d, the head certified by the signed audit verification state that is still authentic under the current key, is missing (tail-truncation) — a relabelled key_version on the checkpoint or high-water mark does not make this a key change",
		pin.HeadID), true, nil
}

// writeAuditCheckpointLocked performs the actual chain-walk + decide + create
// sequence. The caller MUST hold storage.WithAuditCheckpointLock for the
// duration of this call (see WriteAuditCheckpoint).
func (c *KeyorixCore) writeAuditCheckpointLocked(ctx context.Context) (*models.AuditCheckpoint, error) {
	newCP, _, err := c.auditCheckpointCandidate(ctx)
	if err != nil {
		return nil, err
	}
	if newCP.Signature, err = c.signCheckpoint(newCP); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuditCheckpointRefused, err)
	}
	// The row and the high-water mark at this certified length commit together.
	if err := c.commitAuditCheckpoint(ctx, newCP); err != nil {
		return nil, err
	}
	return newCP, nil
}

// auditCheckpointCandidate runs every check a checkpoint write makes and
// returns the unsigned checkpoint of the verified chain, with the
// authenticated retention anchor it was walked from (nil when none). A refusal
// wraps ErrAuditCheckpointRefused. Call it under WithAuditCheckpointLock.
func (c *KeyorixCore) auditCheckpointCandidate(ctx context.Context) (*models.AuditCheckpoint, *storage.AuditChainAnchor, error) {
	if err := c.auditAnchorCheckpointRefusal(); err != nil {
		return nil, nil, err
	}
	// Verify the raw chain (walk only, no checkpoint enforcement) so we never sign
	// a head over a broken chain. Seeded from the current retention anchor (if
	// any and authenticated) so a prior sanctioned purge doesn't permanently
	// refuse checkpointing — see audit_retention_anchor.go.
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load audit chain re-anchor: %w", err)
	}
	// A retention purge does not take this lock: one that overtakes the walk
	// re-walks from the moved anchor, whose purged count is then the one below.
	raw, err := c.walkAuditChainRacingPurge(ctx, storage.AuditChainSegment{Anchor: anchor})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to verify audit chain: %w", err)
	}
	if raw.Reanchored != nil {
		anchor = raw.Reanchored
	}
	if err := c.checkRestartAnchorBoundary(ctx, raw, anchor); err != nil {
		return nil, nil, fmt.Errorf("failed to verify audit chain: %w", err)
	}
	if !raw.Valid {
		return nil, nil, fmt.Errorf("%w a chain that does not verify: %s", ErrAuditCheckpointRefused, raw.Reason)
	}
	// #3257: chained rows removed by sanctioned purges, from the anchor the walk
	// was just seeded from (authenticated, or nil → 0).
	purged := anchorPurgedEvents(anchor)
	// Refuse to re-baseline over a truncation that an AUTHENTICATED prior checkpoint
	// proves — otherwise a scheduled write would silently bless a shortened chain and
	// erase the evidence. An unverifiable prior checkpoint (a stale one after a
	// signing-key change — a KEK-provider migration; a routine DEK rotation no
	// longer affects this KEK-derived key, #502) does not block re-baselining; that
	// is how the system recovers from a key rotation.
	cp, err := c.storage.LatestAuditCheckpoint(ctx)
	if err != nil {
		return nil, nil, err
	}
	if cp != nil {
		if c.checkpointSignatureValid(cp) {
			if reason, tampered, err := c.checkpointTruncationPurged(ctx, raw.ChainedEvents, anchor, cp); err != nil {
				return nil, nil, err
			} else if tampered {
				return nil, nil, fmt.Errorf("%w: %s", ErrAuditCheckpointRefused, reason)
			}
		} else if cp.KeyVersion == c.auditCkptKeyVersion {
			// The prior checkpoint claims the CURRENT signing-key version yet fails its
			// signature. That is tampering, not a key rotation (a rotation would carry a
			// superseded key_version). Re-baselining here would let a DB-level actor
			// launder a tail-truncation by flipping one signature byte: the read path
			// flags this as Valid=false, but a silent re-baseline would write a fresh,
			// authentic checkpoint over the shortened chain and erase that signal. Fail
			// closed and leave the tamper signal standing for an operator to investigate.
			// The row's key_version is not quoted: it equals the configured version here,
			// and the row is the tampered one (INV-CORE-audit-description-no-external-error-text).
			return nil, nil, fmt.Errorf("%w: latest checkpoint #%d fails its signature under the current key version — the checkpoint row was tampered with, not rotated", ErrAuditCheckpointRefused, cp.ID)
		}
		// else: signature fails AND key_version is superseded → consistent with a
		// signing-key rotation (a KEK-provider migration, since #502 — a routine DEK
		// rotation no longer changes this key at all); fall through and re-baseline
		// under the new key (recovery path), unless the signed verification state
		// contradicts the claim (auditVerifyStateTruncation below).
	}
	// Refuse to checkpoint a chain that sits below the certified high-water mark —
	// otherwise a scheduled write would launder a truncation into a fresh, authentic
	// checkpoint (and a fresh high-water), erasing the rollback evidence.
	floor, _, hwTampered, hwReason, err := c.auditHighWaterFloor(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	if hwTampered {
		return nil, nil, fmt.Errorf("%w: %s", ErrAuditCheckpointRefused, hwReason)
	}
	if raw.ChainedEvents+purged < floor {
		return nil, nil, fmt.Errorf("%w: the audit trail (%s) is below the certified high-water mark (%d) — a truncation must be investigated, not re-baselined", ErrAuditCheckpointRefused, describeAuditCount(raw.ChainedEvents, purged, "events"), floor)
	}
	// The checks above excuse a checkpoint or mark that fails its signature
	// under a different key_version, and that field is not authenticated once
	// the signature fails. Never re-baseline a chain the signed verification
	// state, still authentic under the current key, proves was truncated.
	if reason, tampered, err := c.auditVerifyStateTruncation(ctx, raw.ChainedEvents+purged); err != nil {
		return nil, nil, err
	} else if tampered {
		return nil, nil, c.refuseAuditStateTruncation(reason)
	}
	return &models.AuditCheckpoint{
		// Certifies chained + purged (#3257), the unit every count check compares.
		ChainedEvents: raw.ChainedEvents + purged,
		HeadID:        raw.HeadID,
		HeadHash:      raw.HeadHash,
		KeyVersion:    c.auditCkptKeyVersion,
	}, anchor, nil
}

// enforceAuditCheckpoint augments a chain-walk verdict with on-box checkpoint
// verification. It loads the latest checkpoint and authenticates it with the
// current signing key FIRST: the HMAC covers every field (including key_version),
// so nothing the checkpoint claims is trusted until the signature verifies. A row
// altered without the key fails here — there is no field a DB-level actor can set
// to skip enforcement. Once authenticated, the live chain must still be at least
// as long as the checkpoint certified, with the certified head row unchanged; any
// shortfall or head rewrite flips Valid to false.
//
// A signature that does not verify is treated as a tamper signal (Valid=false). It
// also fires for a stale checkpoint signed under a superseded key version after a
// signing-key rotation (a KEK-provider migration — since #502 the signing key is
// KEK-derived, so a routine DEK rotation no longer triggers this at all) — by
// design: we cannot re-verify an old-key signature on-box, and silently trusting
// the unauthenticated key_version field would reopen the bypass. WriteAuditCheckpoint
// re-baselines under the new key (it does not block on an unverifiable checkpoint),
// clearing the state on the next checkpoint write.
//
// anchor is the authenticated retention anchor the walk was seeded from (nil
// without one): its cumulative purged count is credited (#3257), and a
// certified head below its RowID may be gone (#4351).
func (c *KeyorixCore) enforceAuditCheckpoint(ctx context.Context, v *storage.AuditChainVerification, anchor *storage.AuditChainAnchor) error {
	purged := anchorPurgedEvents(anchor)
	if !c.AuditCheckpointsAvailable() {
		return nil
	}
	// Anti-rollback: check the live chain against the certified high-water mark first.
	// This runs even when every checkpoint row has been deleted (the high-water is a
	// separate, single, signed row), so deleting newer checkpoints to surface an older
	// authentic one no longer hides a tail-truncation.
	if err := c.enforceAuditHighWater(ctx, v, purged); err != nil {
		return err
	}
	cp, err := c.storage.LatestAuditCheckpoint(ctx)
	if err != nil {
		return err
	}
	if cp == nil {
		return nil // no checkpoint row; the high-water check above still applied
	}

	v.Checkpointed = true

	// Surface the checkpoint's raw external-notary receipt (if any) on the verdict,
	// regardless of the signature/anchor checks below — an operator or an independent
	// monitor can verify this token against the TSA out-of-band without trusting this
	// server's own verification (#182: the whole point of an external anchor is that
	// it doesn't require trusting the box being anchored). Previously this token was
	// never surfaced anywhere outside the DB row, even though VerifyCheckpointAnchor
	// could already re-check it internally — an operator had no way to pull the proof
	// out for independent verification.
	if len(cp.AnchorToken) > 0 {
		v.AnchorToken = cp.AnchorToken
		v.AnchoredAt = cp.AnchoredAt
		v.AnchorProvider = cp.AnchorProvider
		// Surface whether THIS server can even locally re-verify that token (a trust
		// root is configured) — without this, a recorded-but-never-checked anchor is
		// indistinguishable from a cryptographically confirmed one to anything reading
		// this verdict (#baseline/notary-findings.json#1).
		v.AnchorTrustRootConfigured = c.CheckpointAnchorVerifiable()
	}

	if !c.checkpointSignatureValid(cp) {
		c.failCheckpoint(v, nil,
			fmt.Sprintf("audit checkpoint #%d does not verify under the current signing key — the checkpoint was tampered, or a KEK-provider migration occurred and no fresh checkpoint has been written yet", cp.ID))
		return nil
	}
	reason, tampered, err := c.checkpointTruncationPurged(ctx, v.ChainedEvents, anchor, cp)
	if err != nil {
		return err
	}
	if tampered {
		var brokenID *uint
		if cp.HeadID != 0 {
			id := cp.HeadID
			brokenID = &id
		}
		c.failCheckpoint(v, brokenID, reason)
	}
	// When an external-notary trust root is configured and the latest checkpoint carries
	// an anchor, re-verify the RFC 3161 receipt binds this exact checkpoint. Without this
	// the anchor was written but never checked on the read path — a forged/invalid token
	// would go unnoticed. Only enforced when roots are configured (opt-in); an anchor that
	// fails to verify against a configured root is a tamper signal.
	if c.checkpointAnchorRoots != nil && len(cp.AnchorToken) > 0 {
		if _, _, aerr := c.VerifyCheckpointAnchor(cp); aerr != nil {
			log.Printf("SECURITY: audit checkpoint #%d external anchor failed verification against the configured trust root: %v", cp.ID, aerr)
			c.failCheckpoint(v, nil,
				fmt.Sprintf("audit checkpoint #%d external anchor failed verification against the configured trust root", cp.ID))
		}
	}
	return nil
}

// checkpointTruncation compares the live chain length and certified head against an
// already-authenticated checkpoint, returning (reason, true) when the chain has
// been truncated below it or its certified head row was removed/rewritten. The
// caller MUST have validated cp's signature first.
func (c *KeyorixCore) checkpointTruncation(ctx context.Context, chainedEvents int64, cp *models.AuditCheckpoint) (string, bool, error) {
	return c.checkpointTruncationPurged(ctx, chainedEvents, nil, cp)
}

// checkpointTruncationPurged is checkpointTruncation for a trail from which
// sanctioned retention purges removed chained rows. anchor is the
// authenticated retention anchor (nil when there is none): the count check
// compares chainedEvents + its purged count (#3257) with the certified count,
// and a certified head row that is gone is a sanctioned purge only when its id
// is below the anchor's RowID, the first id no purge removed (#4351, like the
// verification state's pin in auditVerifyStateTruncation). A head row that
// exists must still carry the certified hash.
func (c *KeyorixCore) checkpointTruncationPurged(ctx context.Context, chainedEvents int64, anchor *storage.AuditChainAnchor, cp *models.AuditCheckpoint) (string, bool, error) {
	purged := anchorPurgedEvents(anchor)
	if chainedEvents+purged < cp.ChainedEvents {
		return fmt.Sprintf("audit trail truncated below signed checkpoint #%d: it certified %d chained events, only %s",
			cp.ID, cp.ChainedEvents, describeAuditCount(chainedEvents, purged, "remain")), true, nil
	}
	if cp.HeadID == 0 {
		// The checkpoint certified the empty/genesis chain (no chained events yet);
		// there is no head row to compare. The count check above is the only
		// invariant — the chain only ever grows — so this is not a truncation.
		return "", false, nil
	}
	hash, found, err := c.storage.AuditEntryHashByID(ctx, cp.HeadID)
	if err != nil {
		return "", false, err
	}
	if !found {
		if anchor != nil && cp.HeadID < anchor.RowID {
			return "", false, nil
		}
		return fmt.Sprintf("audit event #%d certified by checkpoint #%d is missing (tail-truncation or genesis re-seed)", cp.HeadID, cp.ID), true, nil
	}
	if hash != cp.HeadHash {
		return fmt.Sprintf("audit event #%d hash differs from signed checkpoint #%d (certified head was rewritten)", cp.HeadID, cp.ID), true, nil
	}
	return "", false, nil
}

// failCheckpoint records a checkpoint-detected tamper on the verdict without
// clobbering a more specific chain-walk failure that may already be present.
func (c *KeyorixCore) failCheckpoint(v *storage.AuditChainVerification, brokenID *uint, reason string) {
	v.Valid = false
	v.CheckpointReason = reason
	if v.Reason == "" {
		v.Reason = reason
	}
	if v.FirstBrokenID == nil && brokenID != nil {
		v.FirstBrokenID = brokenID
	}
}

// checkpointCanonical is the v1 byte string signed/verified for a checkpoint
// written while no audit loss was accepted. Null-separated and version-prefixed
// so fields cannot be ambiguously re-split.
func checkpointCanonical(cp *models.AuditCheckpoint) string {
	return checkpointCanonicalSealed(cp.ChainedEvents, cp.HeadID, cp.HeadHash, cp.KeyVersion, auditSealBinding{})
}

// checkpointCanonical is the byte string a checkpoint is signed and verified
// over under the current seal list (audit_seal.go): v1 without seals, the v2
// form bound to the seal count and newest seal digest otherwise.
func (c *KeyorixCore) checkpointCanonical(cp *models.AuditCheckpoint) string {
	return checkpointCanonicalSealed(cp.ChainedEvents, cp.HeadID, cp.HeadHash, cp.KeyVersion, c.sealBinding())
}

// signCheckpoint signs cp under the current seal binding; it refuses with
// ErrAuditSealsUntrusted while the seal record cannot be trusted.
func (c *KeyorixCore) signCheckpoint(cp *models.AuditCheckpoint) (string, error) {
	return c.signCheckpointUnder(cp, c.sealBinding())
}

func (c *KeyorixCore) checkpointSignatureValid(cp *models.AuditCheckpoint) bool {
	return c.checkpointSigMatches(cp, cp.Signature)
}

// checkpointSigMatches reports whether sig is the valid HMAC over cp's canonical bytes.
// Used for both a checkpoint row (sig == cp.Signature) and the high-water mark (where
// the signature is stored alongside the canonical fields, not on the cp struct).
func (c *KeyorixCore) checkpointSigMatches(cp *models.AuditCheckpoint, sig string) bool {
	return c.checkpointSigMatchesUnder(cp, c.sealBinding(), sig)
}

// --- audit high-water mark (anti-rollback for checkpoints) ---------------------

// bumpWatermark raises the in-memory monotonic high-water mark to n (never lowers it).
func (c *KeyorixCore) bumpWatermark(n int64) {
	c.auditWatermarkMu.Lock()
	if n > c.auditMaxCertified {
		c.auditMaxCertified = n
	}
	c.auditWatermarkMu.Unlock()
}

// watermark returns the in-memory monotonic high-water mark.
func (c *KeyorixCore) watermark() int64 {
	c.auditWatermarkMu.Lock()
	defer c.auditWatermarkMu.Unlock()
	return c.auditMaxCertified
}

// auditHighWaterSep separates fields in the persisted high-water value. It must not be
// "\x00": this value is stored as a plain string via SetSystemMetadata, and PostgreSQL's
// text/varchar columns reject any embedded NUL byte outright ("invalid byte sequence for
// encoding UTF8: 0x00") — a NUL-separated encoding can never actually persist there, so
// every write silently failed and the anti-rollback mark was never saved. \x1f (ASCII
// unit separator) is a single valid UTF-8 byte and never appears in the fields being
// joined (decimal integers, a hex hash, a key-version string, a hex HMAC signature).
const auditHighWaterSep = "\x1f"

// auditHighWaterValue serializes a high-water mark: the checkpoint's chained_events,
// head_id, head_hash, and key_version, plus the HMAC signature, joined with
// auditHighWaterSep so the fields cannot be ambiguously re-split. This intentionally
// does not reuse checkpointCanonical's own (NUL-separated) byte layout — that layout is
// only ever hashed as HMAC input, never persisted as a standalone string, so it doesn't
// need to dodge the Postgres NUL restriction.
func auditHighWaterValue(cp *models.AuditCheckpoint, sig string) string {
	return auditHighWaterValueSealed(cp, auditSealBinding{}, sig)
}

// auditHighWaterValueSealed is auditHighWaterValue for a mark signed under seal
// binding b: without seals the v1 layout, otherwise "v2" with the seal count
// and newest seal digest ahead of the v1 fields. The signature already covers
// the binding (checkpointCanonicalSealed); the stored copy lets `admin restore`
// order a witness and an archive across a seal (auditverify.WriteWitnessIfHigher).
// A binding with a deployment id stores the 9-part "v3" layout: the id, then
// the v2 fields (seal count 0 and an empty digest before any seal).
func auditHighWaterValueSealed(cp *models.AuditCheckpoint, b auditSealBinding, sig string) string {
	if b.DeploymentID != "" {
		return strings.Join([]string{
			"v3",
			b.DeploymentID,
			strconv.Itoa(b.N),
			b.Digest,
			strconv.FormatInt(cp.ChainedEvents, 10),
			strconv.FormatUint(uint64(cp.HeadID), 10),
			cp.HeadHash,
			cp.KeyVersion,
			sig,
		}, auditHighWaterSep)
	}
	if b.N > 0 {
		return strings.Join([]string{
			"v2",
			strconv.Itoa(b.N),
			b.Digest,
			strconv.FormatInt(cp.ChainedEvents, 10),
			strconv.FormatUint(uint64(cp.HeadID), 10),
			cp.HeadHash,
			cp.KeyVersion,
			sig,
		}, auditHighWaterSep)
	}
	return strings.Join([]string{
		"v1",
		strconv.FormatInt(cp.ChainedEvents, 10),
		strconv.FormatUint(uint64(cp.HeadID), 10),
		cp.HeadHash,
		cp.KeyVersion,
		sig,
	}, auditHighWaterSep)
}

// parseAuditHighWater parses a stored high-water value back into a checkpoint snapshot
// and its signature. ok is false on any malformed value (treated as "no mark").
//
// A v2 (sealed) mark parses to the same snapshot; use parseAuditHighWaterBound
// wherever the signature is checked.
func parseAuditHighWater(val string) (cp *models.AuditCheckpoint, sig string, ok bool) {
	cp, _, sig, ok = parseAuditHighWaterSealed(val)
	return cp, sig, ok
}

// parseAuditHighWaterBound is parseAuditHighWater for a signature check under
// the current seal list: a mark whose stored seal binding is not the current
// one (a v1 mark after a seal, a v2 mark naming another seal list) returns an
// empty signature, which never matches, so it reads as tampered like any other
// mark that fails its signature.
func (c *KeyorixCore) parseAuditHighWaterBound(val string) (cp *models.AuditCheckpoint, sig string, ok bool) {
	cp, b, sig, ok := parseAuditHighWaterSealed(val)
	if ok && b != c.sealBinding() {
		sig = ""
	}
	return cp, sig, ok
}

// parseAuditHighWaterSealed parses a v1, v2 (sealed) or v3 (deployment-bound)
// mark with its stored seal binding (zero for v1). A v3 mark needs a valid
// deployment id, and a digest exactly when it names seals.
func parseAuditHighWaterSealed(val string) (cp *models.AuditCheckpoint, b auditSealBinding, sig string, ok bool) {
	parts := strings.Split(val, auditHighWaterSep)
	if len(parts) == 9 && parts[0] == "v3" {
		n, err := strconv.Atoi(parts[2])
		if err != nil || n < 0 || (n == 0) != (parts[3] == "") || !validAuditDeploymentID(parts[1]) {
			return nil, b, "", false
		}
		b = auditSealBinding{N: n, Digest: parts[3], DeploymentID: parts[1]}
		parts = append([]string{"v1"}, parts[4:]...)
	} else if len(parts) == 8 && parts[0] == "v2" {
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 1 || parts[2] == "" {
			return nil, b, "", false
		}
		b = auditSealBinding{N: n, Digest: parts[2]}
		parts = append([]string{"v1"}, parts[3:]...)
	}
	if len(parts) != 6 || parts[0] != "v1" {
		return nil, b, "", false
	}
	chained, err1 := strconv.ParseInt(parts[1], 10, 64)
	headID, err2 := strconv.ParseUint(parts[2], 10, 32)
	if err1 != nil || err2 != nil {
		return nil, b, "", false
	}
	return &models.AuditCheckpoint{
		ChainedEvents: chained,
		HeadID:        uint(headID),
		HeadHash:      parts[3],
		KeyVersion:    parts[4],
	}, b, parts[5], true
}

// auditHighWaterFloor returns the greatest chained-events count this server can prove
// the trail previously reached: the max of the in-memory watermark and a signature-valid
// persistent high-water under the current key. found reports whether a persistent mark
// exists; tampered/reason flag a persistent mark that fails its signature.
//
// strict controls how an unverifiable mark (signature fails) is treated when its
// key_version does NOT match the current signing key:
//   - strict=true (the READ path, enforceAuditHighWater): ALWAYS tamper once any
//     checkpoint exists. The mark's key_version field is attacker-controlled and
//     unauthenticated — a FAILED signature means it cannot be trusted either. #110:
//     the prior version excused any sig failure whose key_version merely differed
//     from the current one, so an attacker could forge the mark with a fabricated
//     key_version + garbage signature and have it accepted as "just an old key" —
//     bypassing the anti-rollback floor entirely (found=true routed around the
//     missing-mark tamper check, and the floor silently stayed at 0 after a
//     restart). This matches the checkpoint ROW's read-path behavior
//     (enforceAuditCheckpoint), which has never had a superseded-key exception.
//   - strict=false (the WRITE/recovery path, WriteAuditCheckpoint, and the
//     non-enforcing SeedAuditWatermark/casAuditHighWaterOn callers): a sig
//     failure under a claimed-superseded key_version is treated as a genuine
//     signing-key rotation (a KEK-provider migration; since #502 a routine DEK
//     rotation no longer changes this key) and ignored, so the system can still
//     self-heal by writing a fresh, correctly-signed checkpoint under the new
//     key. This does not reopen #110:
//     the very next VerifyAuditChain call uses strict=true and will flag the
//     stale/unverifiable mark until that fresh write actually happens.
func (c *KeyorixCore) auditHighWaterFloor(ctx context.Context, strict bool) (floor int64, found, tampered bool, reason string, err error) {
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
	if err != nil {
		return 0, false, false, "", err
	}
	floor, found, tampered, reason, err = c.auditHighWaterStoredFloor(ctx, val, ok, strict)
	if err != nil {
		return 0, false, false, "", err
	}
	return max(floor, c.watermark()), found, tampered, reason, nil
}

// auditHighWaterStoredFloor is auditHighWaterFloor over a stored value the caller
// already read (ok false: no row), WITHOUT the in-memory watermark: floor is what
// that stored mark alone certifies (0 when absent, malformed or not trusted). A
// compare-and-set is made against exactly the value the floor came from
// (casAuditHighWaterOn), and a lost one decides from this stored floor whether
// the other holder already certified enough: the in-memory watermark is often
// already at cp (auditTailCheck and enforceAuditHighWater raise it before the
// checkpoint write), so it says nothing about what the database holds.
func (c *KeyorixCore) auditHighWaterStoredFloor(ctx context.Context, val string, ok, strict bool) (floor int64, found, tampered bool, reason string, err error) {
	if !ok {
		return floor, false, false, "", nil
	}
	cp, sig, parsed := c.parseAuditHighWaterBound(val)
	if !parsed {
		// A malformed mark under a configured key is itself suspicious, but we cannot
		// attribute it; treat as absent rather than asserting a specific floor.
		return floor, false, false, "", nil
	}
	if c.checkpointSigMatches(cp, sig) {
		if cp.ChainedEvents > floor {
			floor = cp.ChainedEvents
		}
		return floor, true, false, "", nil
	}
	// The reasons below do not quote the mark's key_version: it is a value of the row
	// being refused, attacker-writable in exactly this tamper case, and the reason
	// reaches audit rows (INV-CORE-audit-description-no-external-error-text). In the
	// first case it equals the configured version anyway; the claimed version of the
	// second stays readable in the row itself.
	if cp.KeyVersion == c.auditCkptKeyVersion {
		return floor, true, true,
			"audit high-water mark fails its signature under the current key version — the high-water row was tampered with", nil
	}
	if strict {
		if exists, cerr := c.checkpointExists(ctx); cerr != nil {
			return 0, false, false, "", cerr
		} else if exists {
			return floor, true, true,
				"audit high-water mark fails its signature, claiming a key version other than the current one, while signed checkpoints exist — an unverifiable key_version claim is not trusted as proof of a key rotation", nil
		}
	}
	// Lenient path, or no checkpoint exists yet to protect: signature fails and
	// key_version is (claimed) superseded → consistent with a signing-key rotation
	// (a KEK-provider migration); ignore the stale mark (the next checkpoint write
	// re-establishes it under the new key).
	return floor, true, false, "", nil
}

// enforceAuditHighWater flags the verdict if the live chain has regressed below the
// certified high-water mark (the anti-rollback check that catches deletion of newer
// checkpoints + tail-truncation, which the latest-checkpoint comparison alone misses),
// then raises the in-memory watermark to the just-verified length.
//
// The comparison and the watermark are in chained + purged units (#3257), the
// unit the high-water mark certifies; purged is the authenticated anchor count.
func (c *KeyorixCore) enforceAuditHighWater(ctx context.Context, v *storage.AuditChainVerification, purged int64) error {
	// strict=true (#110): the read path must not excuse an unverifiable mark just
	// because it CLAIMS a superseded key_version — that field is unauthenticated
	// once the signature fails, so trusting it lets a forged mark bypass the
	// anti-rollback floor entirely. See auditHighWaterFloor's doc comment.
	floor, found, tampered, reason, err := c.auditHighWaterFloor(ctx, true)
	if err != nil {
		return err
	}
	// A persistent mark that is absent or malformed (found=false, tampered=false) is a
	// rollback attempt WHEN signed checkpoints exist: commitAuditCheckpoint writes the
	// mark with every checkpoint, so a checkpoint without a valid mark means the mark was
	// deleted or garbled to erase the certified length so a truncation reads clean. (With
	// no checkpoint we cannot attribute it — a fresh trail legitimately has neither.)
	if !found && !tampered {
		if exists, cerr := c.checkpointExists(ctx); cerr != nil {
			return cerr
		} else if exists {
			tampered = true
			reason = "audit high-water mark is missing or malformed although signed checkpoints exist — the anti-rollback mark was deleted or tampered with"
		}
	}
	if found || tampered || floor > 0 {
		v.Checkpointed = true
	}
	switch {
	case tampered:
		c.failCheckpoint(v, nil, reason)
	case v.ChainedEvents+purged < floor:
		c.failCheckpoint(v, nil,
			fmt.Sprintf("audit trail truncated below the certified high-water mark: %d events were previously certified, only %s", floor, describeAuditCount(v.ChainedEvents, purged, "remain")))
	}
	c.bumpWatermark(v.ChainedEvents + purged)
	return nil
}

// describeAuditCount renders a live chained count for a truncation message,
// naming the signed purged count when there is one. With purged == 0 the text
// is exactly the pre-#3257 "<n> <suffix>".
func describeAuditCount(chained, purged int64, suffix string) string {
	if purged == 0 {
		return fmt.Sprintf("%d %s", chained, suffix)
	}
	return fmt.Sprintf("%d %s plus %d removed by signed retention purges", chained, suffix, purged)
}

// commitAuditCheckpoint writes cp and advances the persistent high-water mark to
// it in ONE transaction (AUDIT-LOCK-TAILS-1): both commit or neither does. Before,
// the row committed on its own and the mark followed in later statements, so a
// lost acknowledgement of the row (or a failed mark write) left a signed
// checkpoint above the anti-rollback mark until the next checkpoint write. A
// failure here refuses the checkpoint; nothing is half-written, and the next
// write starts from the same state. The in-memory watermark, the witness file,
// the external anchor and the anchor publication follow only after the commit,
// still inside the caller's WithAuditCheckpointLock.
func (c *KeyorixCore) commitAuditCheckpoint(ctx context.Context, cp *models.AuditCheckpoint) error {
	return c.commitAuditCheckpointWith(ctx, cp, c.sealBinding(), nil, nil)
}

// commitAuditCheckpointWith is commitAuditCheckpoint signing the mark under
// bind, with extra run in the same transaction after the mark (nil: nothing)
// and committed run right after the commit, before anything that follows it
// (nil: nothing). extra must use tx only; its error rolls the checkpoint and
// the mark back with it. The deployment mint (audit_deployment_mint.go) writes
// its row, marker and re-signed artifacts through it, under the id it has not
// committed yet, and makes that id the process's in committed.
func (c *KeyorixCore) commitAuditCheckpointWith(ctx context.Context, cp *models.AuditCheckpoint, bind auditSealBinding, extra func(tx storage.Storage) error, committed func()) error {
	sig, err := c.signCheckpointUnder(cp, bind)
	if err != nil {
		return fmt.Errorf("%w: the high-water mark at %d events cannot be signed: %w", ErrAuditCheckpointRefused, cp.ChainedEvents, err)
	}
	val := auditHighWaterValueSealed(cp, bind, sig)
	var bumpTo int64
	var wrote bool
	if err := c.writeAuditCheckpointWithMark(ctx, cp, func(tx storage.Storage) error {
		var err error
		bumpTo, wrote, err = c.casAuditHighWaterOn(ctx, tx, cp, val)
		if err != nil {
			return fmt.Errorf("failed to write audit checkpoint: high-water mark: %w", err)
		}
		if extra != nil {
			return extra(tx)
		}
		return nil
	}); err != nil {
		return err
	}
	if committed != nil {
		committed()
	}
	c.settleAuditHighWater(ctx, cp, bind, val, bumpTo, wrote)
	// Best-effort external anchor (RFC 3161) — never fails the checkpoint write.
	c.anchorCheckpoint(ctx, cp)
	// ADR-127 A1.2: publish after the commit and after the mark's
	// compare-and-set, still inside the lock.
	c.publishAuditAnchor(ctx, cp)
	return nil
}

// writeAuditCheckpointWithMark writes the row cp and runs writeMark through the
// same transaction: both commit or neither does, and cp.ID is cleared when the
// transaction fails (no row carries it). The checkpoint writers
// (commitAuditCheckpoint) and the accept-loss/repair re-seal
// (resealAuditCheckpoint) write their row and their mark only through it.
// writeMark must use tx, never c.storage. Anything outside the database (the
// in-memory watermark, the witness file, the external anchor, the anchor
// publication) belongs after it returns.
func (c *KeyorixCore) writeAuditCheckpointWithMark(ctx context.Context, cp *models.AuditCheckpoint, writeMark func(tx storage.Storage) error) error {
	if err := c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		if err := tx.CreateAuditCheckpoint(ctx, cp); err != nil {
			return fmt.Errorf("failed to write audit checkpoint: %w", err)
		}
		return writeMark(tx)
	}); err != nil {
		cp.ID = 0 // rolled back: no row carries this id
		return err
	}
	return nil
}

// casAuditHighWaterOn raises the stored high-water mark to cp (signed value val)
// through s. The mark only ever advances. bumpTo is the floor the in-memory
// watermark must be raised to; wrote reports whether val was stored.
//
// The write is a compare-and-set against the stored value the floor was read from, not
// an upsert. WithAuditCheckpointLock is exclusive only while the lock holds: after a
// silent loss (docs/design/pooler-lock-loss.md row 15) a second holder can write a higher
// mark between this read and this write, and a last-write-wins upsert would then put the
// lower one back, so a later truncation of the newest events would go unseen. A lost
// compare-and-set re-reads the stored mark: when it alone (not the in-memory
// watermark) already reaches cp, the other holder
// certified at least as much and nothing is written; otherwise it retries once. Losing
// twice is an error: inside commitAuditCheckpoint it rolls the checkpoint back with it.
func (c *KeyorixCore) casAuditHighWaterOn(ctx context.Context, s storage.Storage, cp *models.AuditCheckpoint, val string) (bumpTo int64, wrote bool, err error) {
	for attempt := 0; ; attempt++ {
		old, oldFound, err := s.GetSystemMetadata(ctx, auditHighWaterKey)
		if err != nil {
			return 0, false, fmt.Errorf("failed to read the mark before writing %d events: %w", cp.ChainedEvents, err)
		}
		stored, _, _, _, ferr := c.auditHighWaterStoredFloor(ctx, old, oldFound, false)
		floor := max(stored, c.watermark())
		// Never lower the mark (a legitimate grow only raises it). The first read
		// should never be above cp — WriteAuditCheckpoint refuses to checkpoint below
		// the floor — but be defensive. After a lost write only the STORED mark
		// decides: when it reaches cp the other holder certified at least as much and
		// there is nothing to add; when it is below cp, retry even if the in-memory
		// watermark already equals cp (it was raised before this write, and skipping
		// on it would leave the other holder's lower mark in place).
		if ferr == nil && ((attempt == 0 && cp.ChainedEvents < floor) || (attempt > 0 && cp.ChainedEvents <= stored)) {
			return floor, false, nil
		}
		swapped, err := s.CompareAndSetSystemMetadata(ctx, auditHighWaterKey, old, oldFound, val)
		if err != nil {
			return 0, false, fmt.Errorf("failed to persist the mark at %d events: %w", cp.ChainedEvents, err)
		}
		if swapped {
			return cp.ChainedEvents, true, nil
		}
		if attempt > 0 {
			return 0, false, fmt.Errorf("the mark at %d events was not written: the stored mark changed twice while it was being written (another holder of the audit-checkpoint lock)", cp.ChainedEvents)
		}
	}
}

// settleAuditHighWater finishes a mark write after its commit: it raises the
// in-memory watermark to bumpTo and, when the mark was written, mirrors it to the
// witness file.
func (c *KeyorixCore) settleAuditHighWater(ctx context.Context, cp *models.AuditCheckpoint, bind auditSealBinding, val string, bumpTo int64, wrote bool) {
	c.bumpWatermark(bumpTo)
	if !wrote {
		return
	}
	// design-b3-backup-v2.md §6.3: mirror the just-persisted mark to the
	// host-local witness file `admin restore` compares an archive against.
	// Best-effort and silent-on-disable (auditHighWaterWitnessPath == "" for
	// any deployment `admin backup`/`admin restore` don't support, or a test
	// core with no on-disk database) — a witness-file write failure must
	// never block the checkpoint write that just succeeded above; it only
	// degrades this host's own future rollback detection, logged so an
	// operator can notice.
	//
	// Written only after the compare-and-set above, and never over a witness
	// that certifies more (mirrorAuditWitness): val never lowers the database
	// mark, but the database file itself can be replaced by an older copy,
	// whose lower mark must not reach the witness (129-C11). A refusal is
	// recorded as a verification failure by the checkpoint caller. (Two
	// processes on one host could still finish these file writes in the other
	// order; the witness is SQLite-only, where no second replica shares the
	// database.)
	if c.auditHighWaterWitnessPath != "" {
		c.mirrorAuditWitness(ctx, cp, bind, val)
	}
}

// writeFileAtomic0600 atomically writes data to path (temp file in the same
// directory, fsynced, renamed into place) at mode 0600 — the same
// temp-file-plus-rename shape server/admin's own restore-file writer uses,
// duplicated in miniature here rather than imported: this is the one
// production write internal/core performs directly to a plain filesystem
// path (every other persisted state goes through the storage.Storage
// interface), and it is small enough that pulling in a shared helper
// package for one call site is not worth a new dependency edge.
func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) //nolint:errcheck // no-op once renamed into place below

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		return fmt.Errorf("set file mode: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename into place: %w", err)
	}
	return nil
}
