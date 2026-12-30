// audit_key_transition.go — carrying the audit verification state across a
// change of the checkpoint signing key (rotate-kek, migrate-provider).
//
// Construction, reasoning and crash table: docs/design-audit-key-transition.md.
// In short: before the new key files commit, the command (holding both keys)
// verifies everything under the old key and appends a record to the
// audit_key_transitions row naming both key versions, the certified head and
// the digests of the stored state, high-water mark, retention anchor and
// latest checkpoint, MACed by the old key and, over that, by the new one. After
// the commit, CompleteAuditKeyTransition (the command, then every server start)
// re-signs those artifacts under the new key, writes a fresh checkpoint, saves
// the state carrying key_epoch and, last, appends an in-chain
// system.audit_key_transition event. Until the event exists a read accepts the
// old state row through the record. A missing, forged or wrong-epoch record is
// a sticky discontinuity (kind "key transition"), never a silent restart.
package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	// auditKeyTransitionsKey is the system_metadata row holding every record.
	auditKeyTransitionsKey = "audit_key_transitions" // #nosec G101 -- metadata key name, not a credential
	// auditKeyTransitionEvent is the in-chain record of a completed transition.
	auditKeyTransitionEvent = "system.audit_key_transition"
	// auditKeyTransitionDomain prefixes both MACs, so neither can verify as any
	// other artifact signed with the same key.
	auditKeyTransitionDomain = "auditkeytrans-v1\x00"
	auditKeyTransitionSource = "key-transition"
)

// Completion steps, named for CompleteAuditKeyTransition's test hook.
const (
	aktStepSeals      = "seals"
	aktStepAnchor     = "anchor"
	aktStepHighWater  = "high-water"
	aktStepCheckpoint = "checkpoint"
	aktStepState      = "state"
	aktStepEvent      = "event"
	// aktStepPrepareState runs in PrepareAuditKeyTransition after the state
	// save, before the record is built (same lock section).
	aktStepPrepareState = "prepare-state"
)

// auditKeyTransition is one record. The JSON payload is what both MACs cover.
type auditKeyTransition struct {
	V            int       `json:"v"`
	Seq          int       `json:"seq"`
	OldKID       string    `json:"old_kid"`
	NewKID       string    `json:"new_kid"`
	At           time.Time `json:"at"`
	HeadID       uint      `json:"head_id"`
	HeadHash     string    `json:"head_hash"`
	Certified    int64     `json:"certified"`
	ChainValid   bool      `json:"chain_valid"`
	Reason       string    `json:"reason,omitempty"`
	State        string    `json:"state"`
	HighWater    string    `json:"high_water"`
	Anchor       string    `json:"anchor"`
	CheckpointID uint      `json:"checkpoint_id"`
	Checkpoint   string    `json:"checkpoint"`
	// Seals is the digest of the audit_seals row (audit_seal.go), named only
	// when it authenticated under the old key; completion re-signs it first.
	Seals string `json:"seals,omitempty"`
	// Sealing names the latest checkpoint and high-water mark with the seal
	// binding each authenticated under at prepare, so an accept-loss stopped
	// part way can be resumed on the new key (audit_seal_key_change.go, #3814).
	Sealing *auditKeyTransitionSealing `json:"sealing,omitempty"`
	Prev    string                     `json:"prev"`
	// Reset names the damage of the previous record list this one replaced.
	Reset string `json:"reset,omitempty"`

	payload        []byte
	macOld, macNew string
}

// auditKeyEpoch is what a state row carried over by a transition records.
type auditKeyEpoch struct {
	Seq    int    `json:"seq"`
	Digest string `json:"digest"`
}

func (t *auditKeyTransition) digest() string { return auditDigest(string(t.payload)) }

// auditDigest is the hex SHA-256 of a stored value ("" for an absent one).
func auditDigest(val string) string {
	if val == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(val))
	return hex.EncodeToString(sum[:])
}

// auditCheckpointDigest binds a checkpoint row's signed bytes and signature.
func auditCheckpointDigest(cp *models.AuditCheckpoint) string {
	if cp == nil {
		return ""
	}
	return auditDigest(checkpointCanonical(cp) + "\x00" + cp.Signature)
}

// auditKeyTransitionMAC is HMAC(key, domain || dir || 0 || payload), and for
// the new-key MAC also || 0 || macOld, so the new key attests to the exact
// old-key attestation.
func auditKeyTransitionMAC(key []byte, dir string, payload []byte, macOld string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(auditKeyTransitionDomain + dir + "\x00"))
	mac.Write(payload)
	if dir == "new" {
		mac.Write([]byte("\x00" + macOld))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func encodeAuditKeyTransitions(recs []*auditKeyTransition) string {
	lines := make([]string, len(recs))
	for i, r := range recs {
		lines[i] = strings.Join([]string{"akt-v1", base64.RawURLEncoding.EncodeToString(r.payload), r.macOld, r.macNew}, auditVerifyStateSep)
	}
	return strings.Join(lines, "\n")
}

var errAuditKeyTransitionMalformed = errors.New("the audit key transition record is malformed")

// parseAuditKeyTransitions decodes the row and checks the records link up:
// consecutive seq from 1, each prev the digest of the record before, each
// old key version the previous record's new one. MACs are not checked here.
func parseAuditKeyTransitions(val string) ([]*auditKeyTransition, error) {
	var recs []*auditKeyTransition
	for line := range strings.SplitSeq(val, "\n") {
		parts := strings.Split(line, auditVerifyStateSep)
		if len(parts) != 4 || parts[0] != "akt-v1" {
			return nil, errAuditKeyTransitionMalformed
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, errAuditKeyTransitionMalformed
		}
		r := &auditKeyTransition{}
		if err := json.Unmarshal(payload, r); err != nil || r.V != 1 || r.OldKID == "" || r.NewKID == "" || r.OldKID == r.NewKID {
			return nil, errAuditKeyTransitionMalformed
		}
		r.payload, r.macOld, r.macNew = payload, parts[2], parts[3]
		if n := len(recs); r.Seq != n+1 || (n == 0 && r.Prev != "") ||
			(n > 0 && (r.Prev != recs[n-1].digest() || r.OldKID != recs[n-1].NewKID)) {
			return nil, fmt.Errorf("%w: record #%d does not follow the record before it (seq, prev digest or key version)", errAuditKeyTransitionMalformed, r.Seq)
		}
		recs = append(recs, r)
	}
	return recs, nil
}

// loadAuditKeyTransitions reads and parses the row (nil, false when absent).
// A malformed row is returned as a non-storage error the callers report.
func (c *KeyorixCore) loadAuditKeyTransitions(ctx context.Context) (recs []*auditKeyTransition, found bool, perr, err error) {
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditKeyTransitionsKey)
	if err != nil || !ok {
		return nil, false, nil, err
	}
	recs, perr = parseAuditKeyTransitions(val)
	return recs, true, perr, nil
}

// activeAuditKeyTransition returns the last record when it moved to the
// current key and its new-key MAC verifies.
func (c *KeyorixCore) activeAuditKeyTransition(ctx context.Context) (*auditKeyTransition, error) {
	recs, found, perr, err := c.loadAuditKeyTransitions(ctx)
	if err != nil || !found || perr != nil {
		return nil, err
	}
	last := recs[len(recs)-1]
	if last.NewKID != c.auditCkptKeyVersion || !c.auditKeyTransitionNewMACValid(last) {
		return nil, nil
	}
	return last, nil
}

func (c *KeyorixCore) auditKeyTransitionNewMACValid(r *auditKeyTransition) bool {
	return hmac.Equal([]byte(auditKeyTransitionMAC(c.auditCkptKey, "new", r.payload, r.macOld)), []byte(r.macNew))
}

// decodeAuditVerifyStateCarried is decodeAuditVerifyState that also accepts a
// row signed under the previous key when the active transition record names
// its exact digest and its completion event is not in the chain yet: the
// window between the key-file commit and the state save of completion. Once
// the event exists the state was saved under the new key, so the old row put
// back is a rollback and stays a discontinuity. The accepted state carries
// key_epoch, so the next save keeps the link.
func (c *KeyorixCore) decodeAuditVerifyStateCarried(ctx context.Context, val string) (*auditVerifyState, string, string, error) {
	s, kind, why := c.decodeAuditVerifyState(val)
	if s != nil {
		return s, "", "", nil
	}
	t, err := c.activeAuditKeyTransition(ctx)
	if err != nil || t == nil || t.State != auditDigest(val) {
		return nil, kind, why, err
	}
	if done, err := c.auditKeyTransitionEventExists(ctx, t); err != nil || done {
		return nil, kind, why, err
	}
	parts := strings.Split(val, auditVerifyStateSep)
	if len(parts) != 3 {
		return nil, kind, why, nil
	}
	payload, derr := base64.RawURLEncoding.DecodeString(parts[1])
	var old auditVerifyState
	if derr != nil || json.Unmarshal(payload, &old) != nil || old.V != 1 || old.KID != t.OldKID {
		return nil, kind, why, nil
	}
	old.KeyEpoch = &auditKeyEpoch{Seq: t.Seq, Digest: t.digest()}
	return &old, "", "", nil
}

// auditKeyTransitionProblem checks the transition records against the current
// key and the state s (nil for none); a non-empty reason is a discontinuity.
func (c *KeyorixCore) auditKeyTransitionProblem(ctx context.Context, s *auditVerifyState, ev auditVerifyEvidence) (string, error) {
	recs, found, perr, err := c.loadAuditKeyTransitions(ctx)
	switch {
	case err != nil:
		return "", err
	case !found && s != nil && s.KeyEpoch != nil:
		return fmt.Sprintf("the verification state was carried over by key transition #%d, but the audit_key_transitions record is missing", s.KeyEpoch.Seq), nil
	case !found && ev.keyTransition > 0:
		return fmt.Sprintf("audit event #%d records a key transition, but the audit_key_transitions record is missing", ev.keyTransition), nil
	case !found:
		return "", nil
	case perr != nil:
		return perr.Error(), nil
	}
	kid := c.auditCkptKeyVersion
	last := recs[len(recs)-1]
	switch {
	case last.NewKID == kid:
		if !c.auditKeyTransitionNewMACValid(last) {
			return fmt.Sprintf("key transition #%d to the current key version %q fails its new-key signature (forged or altered)", last.Seq, kid), nil
		}
		if why, err := c.auditKeyTransitionHeadGone(ctx, last); err != nil || why != "" {
			return why, err
		}
	case last.OldKID == kid:
		// Pending: prepared under this key, its key files never committed.
		if !hmac.Equal([]byte(auditKeyTransitionMAC(c.auditCkptKey, "old", last.payload, "")), []byte(last.macOld)) {
			return fmt.Sprintf("pending key transition #%d from the current key version %q fails its old-key signature (forged or altered)", last.Seq, kid), nil
		}
		if n := len(recs); n > 1 && !c.auditKeyTransitionNewMACValid(recs[n-2]) {
			return fmt.Sprintf("key transition #%d to the current key version %q fails its new-key signature (forged or altered)", recs[n-2].Seq, kid), nil
		}
	default:
		// last.OldKID/NewKID are read from the stored record, parsed before any MAC check:
		// not quoted. kid is the current key version from the operator's key files.
		return fmt.Sprintf("the latest key transition (#%d) is for another key epoch than the current key version %q: the key changed without carrying the audit state over", last.Seq, kid), nil
	}
	if s != nil && s.KeyEpoch != nil {
		if e := s.KeyEpoch; e.Seq < 1 || e.Seq > len(recs) || recs[e.Seq-1].digest() != e.Digest {
			return fmt.Sprintf("the verification state was carried over by key transition #%d, which the audit_key_transitions record no longer holds unchanged", e.Seq), nil
		}
	}
	return "", nil
}

// auditKeyTransitionHeadGone: the head a transition certified must still be in
// the chain with its hash, unless a signed retention purge removed it.
func (c *KeyorixCore) auditKeyTransitionHeadGone(ctx context.Context, t *auditKeyTransition) (string, error) {
	if t.HeadID == 0 {
		return "", nil
	}
	hash, found, err := c.storage.AuditEntryHashByID(ctx, t.HeadID)
	switch {
	case err != nil:
		return "", err
	case found && hash == t.HeadHash:
		return "", nil
	case found:
		return fmt.Sprintf("audit event #%d, the head key transition #%d certified, was rewritten", t.HeadID, t.Seq), nil
	}
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to load audit chain re-anchor: %w", err)
	}
	if anchor != nil && t.HeadID < anchor.RowID {
		return "", nil
	}
	return fmt.Sprintf("audit event #%d, the head key transition #%d certified, is missing", t.HeadID, t.Seq), nil
}

// PrepareAuditKeyTransition is the first step of a key change, run by the
// command while this core still holds the OLD checkpoint key and before the
// new key files are written: it verifies everything under the old key, saves
// the verification state (recording a failed walk as a sticky failure, so a
// broken chain is carried over as broken) and appends the cross-signed record
// for newKey/newKeyVersion. A pending record from an aborted earlier attempt is
// replaced. A no-op without a checkpoint key or when the key does not change.
// It refuses while a segment restart is unfinished (ADR-134 §10.2 row 20):
// rotate-kek and migrate-provider call it before writing any key file, so the
// refusal leaves the old key in place for restart-chain --resume-seal.
func (c *KeyorixCore) PrepareAuditKeyTransition(ctx context.Context, newKey []byte, newKeyVersion string) error {
	if err := c.refuseWhileAuditRestartUnfinished(ctx, "checkpoint key change"); err != nil {
		return err
	}
	if !c.AuditCheckpointsAvailable() || newKeyVersion == c.auditCkptKeyVersion {
		return nil
	}
	if len(newKey) == 0 || newKeyVersion == "" {
		return fmt.Errorf("audit key transition: no new checkpoint key")
	}
	v, err := c.VerifyAuditChain(ctx)
	if err != nil {
		return err
	}
	// The state save and the record share one lock section, so no other writer
	// replaces the row between them; the record still names the row only if
	// it reads back authentic (buildAuditKeyTransition).
	var saved *auditVerifyState
	var rejected *auditVerifyRejection
	var failed *auditVerifyFailure
	err = c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		st, rej, err := c.loadAuditVerifyStateForWrite(ctx)
		if err != nil {
			return fmt.Errorf("audit key transition: save the verification state: %w", err)
		}
		rejected = rej
		var f *auditVerifyFailure
		if !v.Valid {
			f = recordAuditVerifyFailure(st, c.now(), auditKeyTransitionSource, v.FirstBrokenID, "before key change: "+v.Reason)
		}
		if err := c.saveAuditVerifyState(ctx, st); err != nil {
			return fmt.Errorf("audit key transition: save the verification state: %w", err)
		}
		// The failure event names st's generation: report it only once that
		// generation is stored (as WriteAuditCheckpointIncremental does). A
		// retried prepare walks the same broken chain and records it then.
		saved, failed = st, f
		if err := c.aktHook(aktStepPrepareState); err != nil {
			return err
		}
		recs, _, perr, err := c.loadAuditKeyTransitions(ctx)
		if err != nil {
			return err
		}
		reset := ""
		if perr != nil {
			// Never block a key change (it may be the response to a compromise):
			// start a new list. The state load above recorded the damage as a
			// sticky discontinuity, and the chain's earlier transition events
			// name records the new list does not hold, so offline reads BROKEN.
			log.Printf("SECURITY: audit key transition record damaged, starting a new one: %v", perr)
			recs, reset = nil, perr.Error()
		}
		if n := len(recs); n > 0 && recs[n-1].OldKID == c.auditCkptKeyVersion {
			recs = recs[:n-1] // an aborted attempt: its key files never committed
		}
		rec, err := c.buildAuditKeyTransition(ctx, recs, st.Gen)
		if err != nil {
			return err
		}
		rec.Reset = reset
		rec.NewKID = newKeyVersion
		if rec.payload, err = json.Marshal(rec); err != nil {
			return err
		}
		rec.macOld = auditKeyTransitionMAC(c.auditCkptKey, "old", rec.payload, "")
		rec.macNew = auditKeyTransitionMAC(newKey, "new", rec.payload, rec.macOld)
		return c.storage.SetSystemMetadata(ctx, auditKeyTransitionsKey, encodeAuditKeyTransitions(append(recs, rec)))
	})
	// The state was saved even when the record could not be written.
	c.reportAuditVerifyStateEvents(ctx, saved, rejected, failed)
	return err
}

// buildAuditKeyTransition fills a record (all but the MACs) from a fresh
// walk and the stored artifacts. The caller holds WithAuditCheckpointLock and
// has just saved the state as generation stateGen.
//
// The record names an artifact only when it authenticates under the current
// (old) key: completion re-signs what the record names under the new key, so
// a forged value named here (a DB-write actor's anchor or high-water mark with
// the old key version label and a junk signature) would come out authentic.
// An artifact that does not authenticate gets an empty digest: it is not
// carried over, and under the new key it reads as it did under the old one
// (an ignored anchor, a tampered high-water mark, a discontinuity for the state).
func (c *KeyorixCore) buildAuditKeyTransition(ctx context.Context, recs []*auditKeyTransition, stateGen uint64) (*auditKeyTransition, error) {
	v, err := c.VerifyAuditChain(ctx)
	if err != nil {
		return nil, err
	}
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return nil, err
	}
	rec := &auditKeyTransition{V: 1, Seq: len(recs) + 1, OldKID: c.auditCkptKeyVersion, At: c.now().UTC(),
		HeadID: v.HeadID, HeadHash: v.HeadHash, Certified: v.ChainedEvents + anchorPurgedEvents(anchor),
		ChainValid: v.Valid, Reason: v.Reason}
	if len(recs) > 0 {
		rec.Prev = recs[len(recs)-1].digest()
	}
	for _, a := range []struct {
		key       string
		dst       *string
		authentic func(val string) bool
	}{
		{auditVerifyStateKey, &rec.State, func(val string) bool {
			s, _, _ := c.decodeAuditVerifyState(val)
			return s != nil && s.Gen == stateGen
		}},
		{auditHighWaterKey, &rec.HighWater, c.auditHighWaterAuthentic},
		{auditRetentionAnchorKey, &rec.Anchor, c.auditRetentionAnchorAuthentic},
		{auditSealsKey, &rec.Seals, c.auditSealsAuthentic},
	} {
		val, ok, err := c.storage.GetSystemMetadata(ctx, a.key)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if !a.authentic(val) {
			log.Printf("SECURITY: audit key transition: the stored %s does not authenticate under key version %q; it is not carried over to the new key", a.key, c.auditCkptKeyVersion)
			continue
		}
		*a.dst = auditDigest(val)
	}
	cp, err := c.storage.LatestAuditCheckpoint(ctx)
	if err != nil {
		return nil, err
	}
	if cp != nil && c.checkpointSignatureValid(cp) {
		rec.CheckpointID, rec.Checkpoint = cp.ID, auditCheckpointDigest(cp)
	}
	var prior *auditKeyTransition
	if n := len(recs); n > 0 && recs[n-1].NewKID == c.auditCkptKeyVersion && c.auditKeyTransitionNewMACValid(recs[n-1]) {
		prior = recs[n-1]
	}
	if rec.Sealing, err = c.auditKeyTransitionSealingFor(ctx, prior); err != nil {
		return nil, err
	}
	return rec, nil
}

// auditHighWaterAuthentic reports whether a stored high-water value is signed
// under the current key and names the current key version.
func (c *KeyorixCore) auditHighWaterAuthentic(val string) bool {
	hw, sig, ok := c.parseAuditHighWaterBound(val)
	return ok && hw.KeyVersion == c.auditCkptKeyVersion && c.checkpointSigMatches(hw, sig)
}

// auditRetentionAnchorAuthentic reports whether a stored retention anchor is
// signed under the current key and names the current key version.
func (c *KeyorixCore) auditRetentionAnchorAuthentic(val string) bool {
	a, ok := parseAuditRetentionAnchor(val)
	return ok && a.keyVersion == c.auditCkptKeyVersion && hmac.Equal([]byte(c.expectedRetentionAnchorSig(a)), []byte(a.sig))
}

// CompleteAuditKeyTransition is the second step, run with the NEW key: by the
// command right after the key files commit, and at every server start before
// the schedulers (a crash in between is completed there). Each step is
// idempotent and the in-chain event comes last, after the state save, so a
// retry after a crash at any point finishes the job. It returns whether anything was done. An error
// means the record or the state cannot be trusted; nothing is re-signed then,
// and the state load reports the discontinuity.
func (c *KeyorixCore) CompleteAuditKeyTransition(ctx context.Context) (bool, error) {
	if !c.AuditCheckpointsAvailable() {
		return false, nil
	}
	var done bool
	var saved *auditVerifyState
	var failed *auditVerifyFailure
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		recs, found, perr, err := c.loadAuditKeyTransitions(ctx)
		if err != nil || !found {
			return err
		}
		if perr != nil {
			return perr
		}
		t := recs[len(recs)-1]
		if t.NewKID != c.auditCkptKeyVersion {
			return nil
		}
		if !c.auditKeyTransitionNewMACValid(t) {
			return fmt.Errorf("key transition #%d to key version %q fails its new-key signature: not completed", t.Seq, t.NewKID)
		}
		stateVal, stateFound, err := c.storage.GetSystemMetadata(ctx, auditVerifyStateKey)
		if err != nil {
			return err
		}
		st, _, why, err := c.decodeAuditVerifyStateCarried(ctx, stateVal)
		if err != nil {
			return err
		}
		if st != nil {
			st.stored = auditVerifyStoredRow{val: stateVal, found: stateFound, read: true}
		}
		if t.State != "" && (st == nil || st.KeyEpoch == nil || st.KeyEpoch.Seq != t.Seq) {
			return fmt.Errorf("key transition #%d: the verification state changed after the transition was prepared (%s): not completed", t.Seq, why)
		}
		// The seal record first: the high-water mark and the checkpoint below
		// are signed bound to it (audit_seal.go).
		sealed, err := c.resignCarriedSeals(ctx, t)
		if err != nil {
			return fmt.Errorf("key transition #%d (%s): %w", t.Seq, aktStepSeals, err)
		}
		done = done || sealed
		seals, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		// Nothing below is signed against a seal list that cannot be trusted
		// (replaced, garbled or left pending after prepare): the mark and the
		// checkpoint would be bound to N < 0. Stop with the transition still
		// open; it completes at the next start once the seals are repaired.
		if seals.problem != "" {
			return fmt.Errorf("key transition #%d (%s): %w: %s; not completed", t.Seq, aktStepSeals, ErrAuditSealsUntrusted, seals.problem)
		}
		if err := c.aktHook(aktStepSeals); err != nil {
			return err
		}
		for _, s := range []struct {
			name string
			run  func(context.Context, *auditKeyTransition) (bool, error)
		}{
			{aktStepAnchor, c.resignCarriedRetentionAnchor},
			{aktStepHighWater, c.resignCarriedHighWater},
		} {
			did, err := s.run(ctx, t)
			if err != nil {
				return fmt.Errorf("key transition #%d (%s): %w", t.Seq, s.name, err)
			}
			done = done || did
			if err := c.aktHook(s.name); err != nil {
				return err
			}
		}
		did, refusal, err := c.writeCarriedCheckpoint(ctx, t)
		if err != nil {
			return err
		}
		done = done || did
		if err := c.aktHook(aktStepCheckpoint); err != nil {
			return err
		}
		// The state save comes before the event: the event is what tells a crash
		// before this save from an old row put back after it.
		if s, _, _ := c.decodeAuditVerifyState(stateVal); st != nil && (s == nil || refusal != "") {
			st.Gen = max(st.Gen, c.auditVerifyGenSeen.Load()) + 1
			if refusal != "" {
				failed = recordAuditVerifyFailure(st, c.now(), auditKeyTransitionSource, nil, refusal)
			}
			if err := c.saveAuditVerifyState(ctx, st); err != nil {
				return err
			}
			saved, done = st, true
		}
		if err := c.aktHook(aktStepState); err != nil {
			return err
		}
		did, err = c.recordAuditKeyTransitionEvent(ctx, t)
		if err != nil {
			return fmt.Errorf("key transition #%d (%s): %w", t.Seq, aktStepEvent, err)
		}
		done = done || did
		return nil
	})
	if err != nil {
		return false, err
	}
	c.reportAuditVerifyStateEvents(ctx, saved, nil, failed)
	if done {
		log.Printf("audit key transition to key version %q completed: the verification state, high-water mark and retention anchor are signed under the new key", c.auditCkptKeyVersion)
	}
	return done, nil
}

func (c *KeyorixCore) aktHook(step string) error {
	if c.auditKeyTransitionHook == nil {
		return nil
	}
	return c.auditKeyTransitionHook(step)
}

// resignCarriedRetentionAnchor re-signs the anchor the record names under the
// current key (same row, purged count and purged break, #5926). The record names an anchor only
// when it authenticated under the old key at prepare. One that already
// authenticates, or differs from the recorded digest, is left alone.
func (c *KeyorixCore) resignCarriedRetentionAnchor(ctx context.Context, t *auditKeyTransition) (bool, error) {
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditRetentionAnchorKey)
	if err != nil || !ok || auditDigest(val) != t.Anchor {
		return false, err
	}
	a, parsed := parseAuditRetentionAnchor(val)
	if !parsed || a.keyVersion != t.OldKID {
		return false, nil
	}
	if err := c.persistAuditRetentionAnchor(ctx, c.storage, a.rowID, a.prevHash, a.entryHash, a.purged, a.brk, a.pubSince); err != nil {
		return false, err
	}
	return true, nil
}

// resignCarriedHighWater re-signs the high-water mark the record names under
// the current key (same count and head). The record names a mark only when it
// authenticated under the old key at prepare.
func (c *KeyorixCore) resignCarriedHighWater(ctx context.Context, t *auditKeyTransition) (bool, error) {
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
	if err != nil || !ok || auditDigest(val) != t.HighWater {
		return false, err
	}
	hw, _, parsed := parseAuditHighWater(val)
	if !parsed || hw.KeyVersion != t.OldKID {
		return false, nil
	}
	hw.KeyVersion = c.auditCkptKeyVersion
	bind := c.sealBinding()
	sig, err := c.signCheckpointUnder(hw, bind)
	if err != nil {
		return false, err
	}
	// Only over the mark the record names (pooler-lock-loss.md row 15): when
	// another holder of the lock wrote a mark since, that mark is not the
	// one to carry over, and it must not be replaced by this older count.
	resigned := auditHighWaterValueSealed(hw, bind, sig)
	swapped, err := c.storage.CompareAndSetSystemMetadata(ctx, auditHighWaterKey, val, true, resigned)
	if err != nil || !swapped {
		return false, err
	}
	// The host witness mirrors every mark write (settleAuditHighWater), this
	// one too: left under the old key, `verify-audit` with the new key alone
	// cannot authenticate it and reads INDETERMINATE (#6114). mirrorAuditWitness
	// still leaves a witness that certifies more than the database in place.
	c.settleAuditHighWater(ctx, hw, bind, resigned, hw.ChainedEvents, true)
	return true, nil
}

func auditKeyTransitionEventText(t *auditKeyTransition) string {
	return fmt.Sprintf("audit key transition #%d: checkpoint key version %s replaced by %s; the verification state was carried over under both keys (record %s)",
		t.Seq, t.OldKID, t.NewKID, t.digest())
}

// auditKeyTransitionEventExists reports whether the in-chain event of t
// (appended last by completion) exists.
func (c *KeyorixCore) auditKeyTransitionEventExists(ctx context.Context, t *auditKeyTransition) (bool, error) {
	evs, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{
		Actions: []string{auditKeyTransitionEvent}, PageSize: 50, Count: storage.AuditCountNone,
	})
	if err != nil {
		return false, err
	}
	for _, e := range evs {
		if strings.Contains(e.Description, t.digest()) {
			return true, nil
		}
	}
	return false, nil
}

// recordAuditKeyTransitionEvent appends the in-chain record once.
func (c *KeyorixCore) recordAuditKeyTransitionEvent(ctx context.Context, t *auditKeyTransition) (bool, error) {
	if exists, err := c.auditKeyTransitionEventExists(ctx, t); err != nil || exists {
		return false, err
	}
	if !c.writeAuditEventFull(ctx, auditKeyTransitionEvent, nil, nil, nil, "", auditKeyTransitionEventText(t)) {
		return false, fmt.Errorf("the in-chain key transition event could not be appended")
	}
	return true, nil
}

// writeCarriedCheckpoint writes the fresh checkpoint under the new key when the
// chain verified at prepare and the latest checkpoint is not already signed
// under it. A refusal (the carried pin or floor proves a truncation) is
// returned as its reason: the state records it as a failure.
func (c *KeyorixCore) writeCarriedCheckpoint(ctx context.Context, t *auditKeyTransition) (done bool, refusal string, err error) {
	if !t.ChainValid {
		return false, "", nil
	}
	cp, err := c.storage.LatestAuditCheckpoint(ctx)
	if err != nil {
		return false, "", err
	}
	if cp != nil && c.checkpointSignatureValid(cp) {
		return false, "", nil
	}
	if _, err := c.writeAuditCheckpointLocked(ctx); err != nil {
		if errors.Is(err, ErrAuditCheckpointRefused) {
			return false, "after key change: " + err.Error(), nil
		}
		return false, "", err
	}
	return true, "", nil
}

// The host witness after a key change
// (#6114). resignCarriedHighWater mirrors the re-signed mark into the witness
// file after its compare-and-set, best effort like every mark write. Once the
// mark carries the new key that step has nothing left to do, so a witness
// write that failed (or a crash between the compare-and-set and the write)
// would leave the witness under the old key for good, and `verify-audit` with
// the new key alone reads INDETERMINATE although the key-rotation runbook says
// VALID. MirrorAuditWitnessAfterKeyChange closes that: rotate-kek and
// migrate-provider run it after the completion, and the server at every start
// once the witness path is wired, so the mark is mirrored again while the
// witness still claims the transition's old key version.

// MirrorAuditWitnessAfterKeyChange mirrors the current high-water mark into
// the host witness file when the witness still claims the old key version of
// the latest key transition (see mirrorCarriedWitness). The server calls it
// once the witness path is wired, since CompleteAuditKeyTransition runs at
// start before that. It reports whether the witness was rewritten; an error
// means the witness still claims the old key after the attempt.
func (c *KeyorixCore) MirrorAuditWitnessAfterKeyChange(ctx context.Context) (bool, error) {
	if c.auditHighWaterWitnessPath == "" || !c.AuditCheckpointsAvailable() {
		return false, nil
	}
	var did bool
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		recs, found, perr, err := c.loadAuditKeyTransitions(ctx)
		if err != nil || !found || perr != nil {
			return err
		}
		t := recs[len(recs)-1]
		if t.NewKID != c.auditCkptKeyVersion {
			return nil
		}
		seals, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if seals.problem != "" {
			return nil
		}
		// Only this run's refusal is recorded below.
		c.auditWitnessRefused.Store(nil)
		did, err = c.mirrorCarriedWitness(ctx, t)
		return err
	})
	c.recordAuditWitnessRefusal(ctx)
	return did, err
}

// mirrorCarriedWitness rewrites the witness with the stored mark when the
// witness claims t's old key version and the mark authenticates under the
// current key (the one t moved to). mirrorAuditWitness keeps its refusal of a
// witness that certifies more than the database, so this never lowers what
// the witness certifies; a missing or unreadable witness is left to the
// checkpoint write and verify-audit, as before. The caller holds the
// audit-checkpoint lock and has loaded the seal list. It returns an error when
// the witness was not refused and still claims the old key afterwards (the
// write failed).
func (c *KeyorixCore) mirrorCarriedWitness(ctx context.Context, t *auditKeyTransition) (bool, error) {
	if c.auditHighWaterWitnessPath == "" {
		return false, nil
	}
	w, _, _, found, err := c.readAuditWitness()
	if err != nil || !found || w.KeyVersion != t.OldKID {
		return false, nil
	}
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditHighWaterKey)
	if err != nil || !ok || !c.auditHighWaterAuthentic(val) {
		return false, err
	}
	hw, bind, _, parsed := parseAuditHighWaterSealed(val)
	if !parsed {
		return false, nil
	}
	c.mirrorAuditWitness(ctx, hw, bind, val)
	if w, _, _, found, err := c.readAuditWitness(); err == nil && found && w.KeyVersion == c.auditCkptKeyVersion {
		return true, nil
	}
	if why := c.auditWitnessRefused.Load(); why != nil {
		return false, nil
	}
	return false, fmt.Errorf("the host's high-water witness file %s still claims the old checkpoint key version %q after key transition #%d: "+
		"`verify-audit` with the new key alone reads INDETERMINATE until it is rewritten (the server retries at its next start; until then pass the old key with --previous-checkpoint-key-file)",
		c.auditHighWaterWitnessPath, t.OldKID, t.Seq)
}
