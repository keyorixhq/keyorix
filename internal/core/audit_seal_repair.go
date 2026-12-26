// audit_seal_repair.go — the record of a repaired audit row (ADR draft
// docs/adr-draft-audit-modified-row-repair.md, option B, §5.3-5.4; #4824).
//
// A row of audit_events changed after it was written is put back to its
// original bytes, proven by its certified hash (a signed pin), and the
// modified bytes are kept in a seal record of kind "repair" (v 2) in the same
// audit_seals list as accepted losses (audit_seal.go): the same seq/prev
// chain, MAC, checkpoint binding and state count, so a deleted, altered,
// moved or replayed record reads BROKEN exactly like a loss seal. Its in-chain
// event is system.audit_row_repaired. A reader that predates v 2 rejects the
// row as malformed and reads BROKEN, never VALID.
//
// After a repair the walk needs no step-over: the original bytes recompute
// and link. Every verifier also checks that each repaired row still carries
// its certified hash (auditRepairedRowsProblem), so a row changed again after
// the repair reads BROKEN at its id. The chain reads "repaired" (offline
// REPAIRED, exit 5), never valid; with an accepted loss as well, "sealed".
//
// This file holds the record and its write sequence (ApplyAuditRowRepair).
// The command and the checks before it writes (offline, two typed names, the
// pin, the original's hash, the plan: ADR §5.1-5.2) are `admin audit repair-row`.
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

const (
	// auditRepairEvent is the in-chain record of a row repair.
	auditRepairEvent = "system.audit_row_repaired"
	// auditSealKindRepair is the kind of a v 2 seal record.
	auditSealKindRepair = "repair"
	// auditControlTypePrefix marks audit control evidence (seals, key
	// transitions, the state marker), which a repair never touches (ADR §3
	// requirement 4).
	auditControlTypePrefix = "system.audit_"
)

// AuditSealRepairRow is one repaired row in a repair record: the hash a signed
// pin certified for it, which pin, the tampered bytes (ModifiedRow, the
// canonical JSON of AuditRowContent) and their digest, and the digest of the
// copy the original was taken from.
type AuditSealRepairRow struct {
	ID                   uint            `json:"id"`
	CertifiedHash        string          `json:"certified_hash"`
	PinSource            string          `json:"pin_source"`
	ModifiedDigest       string          `json:"modified_digest"`
	ModifiedRow          json.RawMessage `json:"modified_row"`
	OriginalSourceDigest string          `json:"original_source_digest"`
}

// AuditRowContent is the canonical form of an audit row kept in a repair
// record: every field the entry hash covers (event_time as Unix microseconds,
// as the hash encodes it), the two hashes, the machine identity and the hash
// version. hash_version is omitted when NULL, so a legacy row's form (and the
// digest of a record of it) is what it was before the column existed.
type AuditRowContent struct {
	ID                uint   `json:"id"`
	EventType         string `json:"event_type"`
	UserID            *uint  `json:"user_id"`
	SecretNodeID      *uint  `json:"secret_node_id"`
	ProjectID         *uint  `json:"project_id"`
	IPAddress         string `json:"ip_address"`
	Description       string `json:"description"`
	Success           *bool  `json:"success"`
	EventTimeMicros   int64  `json:"event_time_us"`
	Diff              string `json:"diff"`
	ImpersonatedBy    *uint  `json:"impersonated_by"`
	ActingAs          *uint  `json:"acting_as"`
	Impersonation     bool   `json:"impersonation"`
	ActorType         string `json:"actor_type"`
	MachineIdentityID *uint  `json:"machine_identity_id"`
	PrevHash          string `json:"prev_hash"`
	EntryHash         string `json:"entry_hash"`
	HashVersion       *int16 `json:"hash_version,omitempty"`
}

// auditRowContentOf is e's canonical form.
func auditRowContentOf(e *models.AuditEvent) AuditRowContent {
	return AuditRowContent{ID: e.ID, EventType: e.EventType, UserID: e.UserID, SecretNodeID: e.SecretNodeID, ProjectID: e.ProjectID,
		IPAddress: e.IPAddress, Description: e.Description, Success: e.Success, EventTimeMicros: e.EventTime.UnixMicro(), Diff: e.Diff,
		ImpersonatedBy: e.ImpersonatedBy, ActingAs: e.ActingAs, Impersonation: e.Impersonation, ActorType: e.ActorType,
		MachineIdentityID: e.MachineIdentityID, PrevHash: e.PrevHash, EntryHash: e.EntryHash, HashVersion: e.HashVersion}
}

func (s *auditSeal) isRepair() bool { return s.Kind == auditSealKindRepair }

// repairedIDs lists the repaired row ids for messages ("#18, #19").
func (s *auditSeal) repairedIDs() string {
	ids := make([]string, len(s.Rows))
	for i, row := range s.Rows {
		ids[i] = "#" + strconv.FormatUint(uint64(row.ID), 10)
	}
	return strings.Join(ids, ", ")
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// auditRepairShapeValid: a v 2 record is a repair of at least one row, in
// strictly ascending id order, each with a certified hash, the digest of its
// recorded modified bytes (which name the same id) and the original source's
// digest; it holds two different typed names and nothing of a loss. The
// independent verifier applies the same rules (internal/auditverify).
func auditRepairShapeValid(r *auditSeal) bool {
	if r.Kind != auditSealKindRepair || len(r.Rows) == 0 || len(r.Gaps) > 0 || r.Truncation != nil || len(r.Unpinned) > 0 {
		return false
	}
	op, ap := strings.TrimSpace(r.Operator), strings.TrimSpace(r.Approver)
	if op == "" || ap == "" || strings.EqualFold(op, ap) {
		return false
	}
	var prev uint
	for _, row := range r.Rows {
		if row.ID <= prev || !isSHA256Hex(row.CertifiedHash) || !isSHA256Hex(row.OriginalSourceDigest) ||
			len(row.ModifiedRow) == 0 || auditDigest(string(row.ModifiedRow)) != row.ModifiedDigest {
			return false
		}
		var content AuditRowContent
		if json.Unmarshal(row.ModifiedRow, &content) != nil || content.ID != row.ID {
			return false
		}
		prev = row.ID
	}
	return true
}

// auditSealsCoverID reports whether id lies inside a loss a record after
// recs[:k] accepted (a gap, or a truncation's lost tail): a repaired row a
// later accepted loss removed is gone legitimately.
func auditSealsCoverID(recs []*auditSeal, k int, id uint) bool {
	for _, r := range recs[k:] {
		for _, g := range r.Gaps {
			if id > g.LastGoodID && id < g.ResumeID {
				return true
			}
		}
		if t := r.Truncation; t != nil && id > t.SurvivingHeadID && id <= t.CertifiedHeadID {
			return true
		}
	}
	return false
}

// auditRepairedRowsProblem checks every row an authenticated repair record
// names still carries the certified hash it was restored to. A row that is gone
// is accepted only when a later accepted loss or a sanctioned retention purge
// removed it. It returns the first offending id and the reason, or "" when
// every repaired row holds.
//
// recs are seal records authenticated under the checkpoint key, written only
// offline by a key holder; the loop costs one indexed lookup per repaired row.
func (c *KeyorixCore) auditRepairedRowsProblem(ctx context.Context, recs []*auditSeal) (uint, string, error) { // nosemgrep: keyorix-unbounded-bulk-slice-param -- authenticated seal records (checkpoint-key MAC, offline writes only), not request input
	for i, r := range recs {
		if !r.isRepair() {
			continue
		}
		for _, row := range r.Rows {
			hash, found, err := c.storage.AuditEntryHashByID(ctx, row.ID)
			if err != nil {
				return 0, "", err
			}
			if found {
				if hash != row.CertifiedHash {
					return row.ID, fmt.Sprintf("audit event #%d, repaired by seal #%d to its certified hash, no longer carries it: the row was changed again after the repair", row.ID, r.Seq), nil
				}
				continue
			}
			if auditSealsCoverID(recs, i+1, row.ID) {
				continue
			}
			anchor, err := c.loadAuditRetentionAnchor(ctx)
			if err != nil {
				return 0, "", fmt.Errorf("failed to load audit chain re-anchor: %w", err)
			}
			if anchor != nil && row.ID < anchor.RowID {
				continue
			}
			return row.ID, fmt.Sprintf("audit event #%d, repaired by seal #%d, is missing: it was removed after the repair", row.ID, r.Seq), nil
		}
	}
	return 0, "", nil
}

// AuditRowRepairRow is one row ApplyAuditRowRepair restores.
type AuditRowRepairRow struct {
	// CertifiedHash is the row's original entry hash, fixed by a signed pin;
	// PinSource names the pin (e.g. "signed checkpoint #12").
	CertifiedHash string
	PinSource     string
	// Modified is the row as it is now; Original is the proven original (same
	// id, EntryHash equal to CertifiedHash).
	Modified, Original *models.AuditEvent
	// OriginalSourceDigest is the hex SHA-256 of the copy Original was taken
	// from (a backup archive, a row export, a database file).
	OriginalSourceDigest string
}

// AuditRowRepair is a repair the caller has proven (ADR §5.2).
type AuditRowRepair struct {
	Rows []AuditRowRepairRow
	// Operator and Approver are two different typed names (not authenticated:
	// they do not prove two people took part); OSUser the host user.
	Operator, Approver, OSUser, Reason string
	// Evidence is the hex SHA-256 of the evidence the operator kept.
	Evidence string
}

// AuditRowRestorer writes original's bytes back into its audit_events row.
type AuditRowRestorer func(ctx context.Context, original *models.AuditEvent) error

// AuditRowRepairResult is what ApplyAuditRowRepair wrote.
type AuditRowRepairResult struct {
	Seq        int
	Digest     string
	Checkpoint *models.AuditCheckpoint
	HighWater  string
}

// ErrAuditRowRepairRefused: the repair was refused before anything was written.
var ErrAuditRowRepairRefused = errors.New("audit row repair refused")

func auditRepairRefused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrAuditRowRepairRefused, fmt.Sprintf(format, args...))
}

// auditRowRepairProblem checks req on its own: the shape a verifier would
// reject, and a control event, which a repair never touches.
func auditRowRepairProblem(req *AuditRowRepair) error {
	op, ap := strings.TrimSpace(req.Operator), strings.TrimSpace(req.Approver)
	switch {
	case len(req.Rows) == 0:
		return auditRepairRefused("no row named")
	case op == "" || ap == "" || strings.TrimSpace(req.Reason) == "" || !isSHA256Hex(strings.ToLower(req.Evidence)):
		return auditRepairRefused("an operator, an approver, a reason and the evidence SHA-256 are required")
	case strings.EqualFold(op, ap):
		return auditRepairRefused("the operator and the approver must be two different names (typed, not authenticated: they do not prove that two people took part)")
	}
	var prev uint
	for _, row := range req.Rows {
		m, o := row.Modified, row.Original
		switch {
		case m == nil || o == nil || m.ID == 0 || m.ID != o.ID:
			return auditRepairRefused("each row needs its modified and original bytes, under the same id")
		case m.ID <= prev:
			return auditRepairRefused("rows must be named once each, in ascending id order")
		case !isSHA256Hex(row.CertifiedHash) || o.EntryHash != row.CertifiedHash:
			return auditRepairRefused("audit event #%d: the original's entry hash is not the certified hash", m.ID)
		case !isSHA256Hex(strings.ToLower(row.OriginalSourceDigest)) || strings.TrimSpace(row.PinSource) == "":
			return auditRepairRefused("audit event #%d: the pin source and the original source's SHA-256 are required", m.ID)
		case strings.HasPrefix(m.EventType, auditControlTypePrefix) || strings.HasPrefix(o.EventType, auditControlTypePrefix):
			return auditRepairRefused("audit event #%d is audit control evidence (%s): it is never repaired", m.ID, o.EventType)
		}
		prev = m.ID
	}
	return nil
}

// ApplyAuditRowRepair writes a repair the caller has proven (ADR §5.2: every
// server stopped, the exclusive admin lock, the pin, the original's hash, a
// clean walk with the originals in place, the plan confirmed), in the order
// of accept-loss so a crash after any step reads BROKEN:
//
//  1. the repair record (v 2) in audit_seals;
//  2. each original row back, through restore;
//  3. the in-chain system.audit_row_repaired event;
//  4. a fresh checkpoint and high-water mark bound to the seal list;
//  5. the verification state, with the break moved to its accepted list.
//
// It refuses before writing anything a request a verifier would reject, a
// control event, a row already repaired or inside an accepted loss, and a seal
// list that cannot be trusted or has an unfinished record. Completing an
// unfinished repair (--resume-seal) is the command's (PR 2).
func (c *KeyorixCore) ApplyAuditRowRepair(ctx context.Context, req *AuditRowRepair, restore AuditRowRestorer) (*AuditRowRepairResult, error) {
	if req == nil || restore == nil {
		return nil, auditRepairRefused("no repair")
	}
	if !c.AuditCheckpointsAvailable() {
		return nil, auditRepairRefused("the checkpoint signing key is not loaded")
	}
	if err := auditRowRepairProblem(req); err != nil {
		return nil, err
	}
	res := &AuditRowRepairResult{}
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		set, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if set.problem != "" {
			return auditRepairRefused("the audit seal record cannot be trusted: %s", set.problem)
		}
		recs := set.recs
		if slices.ContainsFunc(recs, (*auditSeal).isRestart) {
			return auditRepairRefused("the audit chain was restarted (a segment restart record is present): this server does not repair rows of a restarted chain yet (ADR-134 §7)")
		}
		for _, row := range req.Rows {
			for _, r := range recs {
				if r.isRepair() && slices.ContainsFunc(r.Rows, func(x AuditSealRepairRow) bool { return x.ID == row.Modified.ID }) {
					return auditRepairRefused("audit event #%d was already repaired by seal #%d: a later change of it is a new break", row.Modified.ID, r.Seq)
				}
			}
			if auditSealsCoverID(recs, 0, row.Modified.ID) {
				return auditRepairRefused("audit event #%d lies inside an accepted loss", row.Modified.ID)
			}
		}
		rec, err := c.auditRepairRecord(ctx, req, recs)
		if err != nil {
			return err
		}
		st, _, err := c.loadAuditVerifyStateUnobserved(ctx)
		if err != nil {
			return err
		}
		accepted := make([]AuditSealAccepted, 0, len(req.Rows))
		for _, row := range req.Rows {
			accepted = append(accepted, AuditSealAccepted{What: "walk", Reason: fmt.Sprintf("audit event #%d's recorded entry_hash does not match the row's contents (the row was changed after it was written; restored to its certified original)", row.Modified.ID)})
		}
		accepted = append(accepted, auditLossAccepted(st, nil, nil)...)

		if err := c.storage.SetSystemMetadata(ctx, auditSealsKey, encodeAuditSeals(append(recs, rec))); err != nil {
			return fmt.Errorf("repair-row: write the seal record: %w", err)
		}
		if err := c.sealHook("record"); err != nil {
			return err
		}
		for _, row := range req.Rows {
			if err := restore(ctx, row.Original); err != nil {
				return fmt.Errorf("repair-row: restore audit event #%d (the repair stays incomplete and reads broken): %w", row.Original.ID, err)
			}
			hash, found, err := c.storage.AuditEntryHashByID(ctx, row.Original.ID)
			if err != nil {
				return err
			}
			if !found || hash != row.CertifiedHash {
				return fmt.Errorf("repair-row: audit event #%d does not carry its certified hash after the restore (the repair stays incomplete and reads broken)", row.Original.ID)
			}
		}
		if err := c.sealHook("row"); err != nil {
			return err
		}
		if set, err = c.loadAuditSeals(ctx); err != nil {
			return err
		}
		if !set.pending {
			return fmt.Errorf("repair-row: the seal record does not verify after writing it: %s", set.problem)
		}
		last := set.recs[len(set.recs)-1]
		res.Seq, res.Digest = last.Seq, last.digest()
		// The head the record named must still be there with its hash: a row
		// removed since would be sealed over unrecorded; the re-seal checks it
		// again after its walk (resealAuditCheckpoint). The record names no
		// count (a repair removes nothing), so the head is the whole pin.
		pin := AuditSealCount{HeadID: rec.After.HeadID, HeadHash: rec.After.HeadHash}
		if why, err := c.auditSealPinProblem(ctx, pin); err != nil {
			return err
		} else if why != "" {
			return fmt.Errorf("repair-row: the audit chain changed since the repair record was written: %s; the repair stays incomplete and reads broken: investigate", why)
		}
		if !c.writeAuditEventFull(ctx, auditRepairEvent, nil, nil, nil, "", auditSealEventText(last)) {
			return fmt.Errorf("repair-row: the in-chain %s event could not be appended (the repair stays incomplete and reads broken)", auditRepairEvent)
		}
		if err := c.sealHook("event"); err != nil {
			return err
		}
		if set, err = c.loadAuditSeals(ctx); err != nil {
			return err
		}
		if set.problem != "" {
			return fmt.Errorf("repair-row: the seal record does not verify after writing it: %s", set.problem)
		}
		cp, hw, err := c.resealAuditCheckpoint(ctx, false, pin)
		if err != nil {
			return err
		}
		res.Checkpoint, res.HighWater = cp, hw
		if err := c.sealHook("high-water"); err != nil {
			return err
		}
		return c.saveSealedAuditVerifyState(ctx, last.Seq, accepted, cp)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// auditRepairRecord builds and signs the v 2 record for req after recs. After
// names the chain head when the repair is written (the in-chain event follows
// it); a repair removes nothing, so its Events and LostEvents are 0.
func (c *KeyorixCore) auditRepairRecord(ctx context.Context, req *AuditRowRepair, recs []*auditSeal) (*auditSeal, error) {
	rec := &auditSeal{V: 2, Kind: auditSealKindRepair, Seq: len(recs) + 1, At: c.now().UTC(), Operator: strings.TrimSpace(req.Operator),
		Approver: strings.TrimSpace(req.Approver), OSUser: req.OSUser, Reason: strings.TrimSpace(req.Reason), Evidence: strings.ToLower(req.Evidence)}
	if len(recs) > 0 {
		rec.Prev = recs[len(recs)-1].digest()
	}
	head, err := c.storage.MaxAuditEventID(ctx)
	if err != nil {
		return nil, err
	}
	rec.After.HeadID = head
	for _, row := range req.Rows {
		modified, err := json.Marshal(auditRowContentOf(row.Modified))
		if err != nil {
			return nil, err
		}
		rec.Rows = append(rec.Rows, AuditSealRepairRow{ID: row.Modified.ID, CertifiedHash: row.CertifiedHash, PinSource: strings.TrimSpace(row.PinSource),
			ModifiedDigest: auditDigest(string(modified)), ModifiedRow: modified, OriginalSourceDigest: strings.ToLower(row.OriginalSourceDigest)})
		if row.Modified.ID == head {
			rec.After.HeadHash = row.CertifiedHash
		}
	}
	if rec.After.HeadHash == "" && head != 0 {
		if rec.After.HeadHash, _, err = c.storage.AuditEntryHashByID(ctx, head); err != nil {
			return nil, err
		}
	}
	if rec.payload, err = json.Marshal(rec); err != nil {
		return nil, err
	}
	if !auditRepairShapeValid(rec) {
		return nil, auditRepairRefused("the repair record would not be well formed")
	}
	rec.kid = c.auditCkptKeyVersion
	rec.mac = auditSealMAC(c.auditCkptKey, rec.kid, rec.payload)
	return rec, nil
}
