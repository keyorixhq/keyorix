package auditverify

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Accepted audit losses (`keyorix-server admin audit accept-loss`): the
// audit_seals row written by internal/core/audit_seal.go. Byte-identical,
// independent reimplementation of its parser, MAC and walk rules; the
// differential tests build the fixtures with the real core code path.
//
// The same row holds repair records (v 2, kind "repair",
// internal/core/audit_seal_repair.go): a row modified after it was written and
// restored to the hash a signed pin certified. A chain whose records are all
// repairs reads REPAIRED, one with any accepted loss SEALED; never VALID.
//
// And segment restart records (v 3, kind "restart", ADR-134 §5.1, restart.go):
// the chain before closed.tail is closed and committed byte for byte, and a
// new segment starts at a version 4 genesis row. A chain with one reads
// RESTARTED at best; never VALID.
const (
	auditSealsKey    = "audit_seals"
	auditSealEvent   = "system.audit_loss_accepted"
	auditRepairEvent = "system.audit_row_repaired"
	auditSealDomain  = "auditseal-v1\x00"
	// SealKindLoss and SealKindRepair are the kinds of seal record
	// (SealSummary.Kind).
	SealKindLoss    = "loss"
	SealKindRepair  = "repair"
	SealKindRestart = "restart"
)

// SealRepairRow is one repaired row (internal/core.AuditSealRepairRow).
type SealRepairRow struct {
	ID                   uint64          `json:"id"`
	CertifiedHash        string          `json:"certified_hash"`
	PinSource            string          `json:"pin_source"`
	ModifiedDigest       string          `json:"modified_digest"`
	ModifiedRow          json.RawMessage `json:"modified_row"`
	OriginalSourceDigest string          `json:"original_source_digest"`
}

// SealGap is one accepted gap (internal/core.AuditSealGap).
type SealGap struct {
	LastGoodID   uint64 `json:"last_good_id"`
	LastGoodHash string `json:"last_good_hash"`
	ResumeID     uint64 `json:"resume_id"`
	ResumeHash   string `json:"resume_hash"`
}

// SealTruncation is an accepted tail loss (internal/core.AuditSealTruncation).
type SealTruncation struct {
	CertifiedHeadID   uint64 `json:"certified_head_id"`
	CertifiedHeadHash string `json:"certified_head_hash"`
	SurvivingHeadID   uint64 `json:"surviving_head_id"`
}

// SealSpan is a range of surviving rows no signed artifact pinned when the
// loss was accepted (internal/core.AuditSealSpan).
type SealSpan struct {
	FromID    uint64 `json:"from_id"`
	ThroughID uint64 `json:"through_id"`
}

// SealCount is a certified or surviving chain size (chained + purged units).
type SealCount struct {
	Events   int64  `json:"events"`
	HeadID   uint64 `json:"head_id"`
	HeadHash string `json:"head_hash"`
	Source   string `json:"source,omitempty"`
}

// SealAnchor is the anchor an acceptance named (internal/core.AuditSealAnchor):
// the SHA-256 of an export-checkpoint file, verified at acceptance when the
// file was passed (--anchor), recorded only when just its digest was
// (--anchor-sha256).
type SealAnchor struct {
	Digest        string `json:"digest"`
	Verified      bool   `json:"verified"`
	ChainedEvents int64  `json:"chained_events,omitempty"`
	HeadID        uint64 `json:"head_id,omitempty"`
	HeadHash      string `json:"head_hash,omitempty"`
}

// Seal is one parsed, not yet authenticated record.
type Seal struct {
	V          int             `json:"v"`
	Seq        int             `json:"seq"`
	Prev       string          `json:"prev"`
	At         time.Time       `json:"at"`
	Operator   string          `json:"operator"`
	OSUser     string          `json:"os_user"`
	Reason     string          `json:"reason"`
	Evidence   string          `json:"evidence"`
	Gaps       []SealGap       `json:"gaps,omitempty"`
	Truncation *SealTruncation `json:"truncation,omitempty"`
	Before     *SealCount      `json:"before,omitempty"`
	After      SealCount       `json:"after"`
	LostEvents int64           `json:"lost_events"`
	Anchor     *SealAnchor     `json:"anchor,omitempty"`
	// Unpinned: a rewrite of these rows before the acceptance cannot be
	// excluded (#3802). Absent on records written before it was recorded.
	Unpinned []SealSpan `json:"unpinned,omitempty"`
	// Kind, Approver and Rows: a v 2 repair record only (Kind and Approver
	// also on a v 3 restart record).
	Kind     string          `json:"kind,omitempty"`
	Approver string          `json:"approver,omitempty"`
	Rows     []SealRepairRow `json:"rows,omitempty"`
	// The rest: a v 3 segment restart record only (SegmentRestart).
	SegmentRestart

	payload  []byte
	kid, mac string
}

// Digest is the hex SHA-256 of the record's payload.
func (s *Seal) Digest() string {
	sum := sha256.Sum256(s.payload)
	return hex.EncodeToString(sum[:])
}

// IsRepair reports whether the record is a row repair (v 2).
func (s *Seal) IsRepair() bool { return s.Kind == SealKindRepair }

// IsRestart reports whether the record is a segment restart (v 3).
func (s *Seal) IsRestart() bool { return s.Kind == SealKindRestart }

// kind is the record's SealKind*.
func (s *Seal) kind() string {
	if s.Kind == "" {
		return SealKindLoss
	}
	return s.Kind
}

// KeyVersion is the key version the record claims it is signed under.
func (s *Seal) KeyVersion() string { return s.kid }

// MACValid reports whether the record's MAC verifies under key.
func (s *Seal) MACValid(key []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(auditSealDomain + s.kid + "\x00"))
	mac.Write(s.payload)
	return hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(s.mac))
}

// SealStatus reports what this run found for the seal records.
type SealStatus struct {
	Present bool `json:"present"`
	Records int  `json:"records"`
	// Authenticated: every record verified under the supplied checkpoint key
	// and matches the in-chain events.
	Authenticated bool `json:"authenticated"`
	// Seals are the authenticated records, for the report.
	Seals []SealSummary `json:"seals,omitempty"`
}

// SealSummary is one authenticated record in the report.
type SealSummary struct {
	Seq int `json:"seq"`
	// Kind is SealKindLoss (an accepted loss) or SealKindRepair (repaired
	// rows, listed in Rows, approved by Approver).
	Kind       string    `json:"kind"`
	At         time.Time `json:"at"`
	Operator   string    `json:"operator"`
	Reason     string    `json:"reason"`
	Evidence   string    `json:"evidence"`
	Gaps       []SealGap `json:"gaps,omitempty"`
	Truncated  bool      `json:"truncated,omitempty"`
	LostEvents int64     `json:"lost_events"`
	Digest     string    `json:"digest"`
	// Anchor is the anchor the acceptance named, checked against --anchor.
	Anchor *SealAnchorCheck `json:"anchor,omitempty"`
	// Unpinned are the surviving rows before the loss that nothing signed
	// pinned at acceptance: a rewrite of them before it cannot be excluded.
	Unpinned []SealSpan      `json:"unpinned,omitempty"`
	Approver string          `json:"approver,omitempty"`
	Rows     []SealRepairRow `json:"rows,omitempty"`
	// Segment is the segment a restart record opened (SealKindRestart).
	Segment int `json:"segment,omitempty"`
}

// Values of SealAnchorCheck.Check.
const (
	SealAnchorNotSupplied     = "not_supplied"    // no --anchor was passed
	SealAnchorDiffers         = "differs"         // --anchor is another file
	SealAnchorUnauthenticated = "unauthenticated" // the same file, which did not authenticate
	SealAnchorNotCovering     = "not_covering"    // the same file, certified before the lost rows
	SealAnchorMatches         = "matches"         // the same file, authenticated, covers the loss
)

// SealAnchorCheck is a seal's anchor compared with the --anchor of this run:
// the SHA-256 of the supplied file must equal the recorded digest, and the
// file must authenticate and certify a head past the last surviving row before
// a gap (or past a truncation's surviving head), the rule accept-loss applies
// to --anchor. Only --anchor-sha256 digests were never checked before.
type SealAnchorCheck struct {
	Digest string `json:"digest"`
	// VerifiedAtAcceptance: the file itself was checked when the loss was
	// accepted; false when only its digest was recorded.
	VerifiedAtAcceptance bool   `json:"verified_at_acceptance"`
	Check                string `json:"check"`
	Detail               string `json:"detail"`
}

var errSealMalformed = errors.New("the audit_seals record is malformed")

// ParseSeals decodes the stored row and checks the records link up
// (consecutive seq from 1, prev digests) and are well formed, as
// internal/core.parseAuditSeals does. MACs are not checked.
func ParseSeals(val string) ([]*Seal, error) {
	var recs []*Seal
	for line := range strings.SplitSeq(val, "\n") {
		parts := strings.Split(line, "\x1f")
		if len(parts) != 4 || parts[0] != "aseal-v1" || parts[2] == "" {
			return nil, errSealMalformed
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, errSealMalformed
		}
		r := &Seal{}
		if err := json.Unmarshal(payload, r); err != nil || r.V < 1 || r.V > 3 || !sealShapeValid(r) {
			return nil, errSealMalformed
		}
		r.payload, r.kid, r.mac = payload, parts[2], parts[3]
		if n := len(recs); r.Seq != n+1 || (n == 0 && r.Prev != "") || (n > 0 && r.Prev != recs[n-1].Digest()) {
			return nil, fmt.Errorf("%w: record #%d does not follow the record before it (seq or prev digest)", errSealMalformed, r.Seq)
		}
		recs = append(recs, r)
	}
	return recs, nil
}

// sealShapeValid: a v 2 record is a well-formed repair (repairShapeValid), a
// v 3 record a well-formed segment restart (restartShapeValid); any other is
// an accepted loss with nothing of a repair or a restart. ParseSeals refuses
// every version but 1, 2 and 3, so a reader that predates a version reads the
// row as untrusted (BROKEN).
func sealShapeValid(r *Seal) bool {
	switch {
	case r.V == 3:
		return restartShapeValid(r)
	case !r.SegmentRestart.empty():
		return false
	case r.V == 2:
		return repairShapeValid(r)
	}
	if r.Kind != "" || r.Approver != "" || len(r.Rows) > 0 {
		return false
	}
	if len(r.Gaps) == 0 && r.Truncation == nil {
		return false
	}
	var prev uint64
	for i, g := range r.Gaps {
		if g.ResumeID == 0 || g.ResumeID <= g.LastGoodID || g.ResumeHash == "" || (i > 0 && g.LastGoodID < prev) {
			return false
		}
		prev = g.ResumeID
	}
	return true
}

// repairShapeValid mirrors internal/core.auditRepairShapeValid: at least one
// row, ids strictly ascending, a certified hash and an original source digest
// (64 lowercase hex) per row, recorded modified bytes whose SHA-256 is the
// recorded digest and which name the same id, two different people, nothing
// of a loss.
func repairShapeValid(r *Seal) bool {
	if r.Kind != SealKindRepair || len(r.Rows) == 0 || len(r.Gaps) > 0 || r.Truncation != nil || len(r.Unpinned) > 0 {
		return false
	}
	op, ap := strings.TrimSpace(r.Operator), strings.TrimSpace(r.Approver)
	if op == "" || ap == "" || strings.EqualFold(op, ap) {
		return false
	}
	var prev uint64
	for _, row := range r.Rows {
		sum := sha256.Sum256(row.ModifiedRow)
		if row.ID <= prev || !isLowerSHA256Hex(row.CertifiedHash) || !isLowerSHA256Hex(row.OriginalSourceDigest) ||
			len(row.ModifiedRow) == 0 || hex.EncodeToString(sum[:]) != row.ModifiedDigest {
			return false
		}
		var content struct {
			ID uint64 `json:"id"`
		}
		if json.Unmarshal(row.ModifiedRow, &content) != nil || content.ID != row.ID {
			return false
		}
		prev = row.ID
	}
	return true
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// sealBinding is what checkpoints written after the seals are bound to
// (internal/core.auditSealBinding): N = 0 is the v1 canonical form. A
// DeploymentID moves it to the v3 form.
type sealBinding struct {
	N            int
	Digest       string
	DeploymentID string
}

func sealBindingOf(recs []*Seal) sealBinding {
	if len(recs) == 0 {
		return sealBinding{}
	}
	return sealBinding{N: len(recs), Digest: recs[len(recs)-1].Digest()}
}

// sealedGap is a gap with the record that accepted it.
type sealedGap struct {
	SealGap
	seq int
}

func sealedGaps(recs []*Seal) []sealedGap {
	var out []sealedGap
	for _, r := range recs {
		for _, g := range r.Gaps {
			out = append(out, sealedGap{g, r.Seq})
		}
	}
	slices.SortFunc(out, func(a, b sealedGap) int { return cmp.Compare(a.ResumeID, b.ResumeID) })
	return out
}

var sealEventDigestRE = regexp.MustCompile(`\(record ([0-9a-f]{64})\)`)

// sealEvent is an in-chain system.audit_loss_accepted (repair false) or
// system.audit_row_repaired (repair true) row.
type sealEvent struct {
	id     uint64
	digest string
	repair bool
}

// loadedSeals is what loadSeals found: the parsed records (nil when absent),
// whether they authenticated under the supplied key, and why not.
type loadedSeals struct {
	recs          []*Seal
	authenticated bool
	problem       string
	// staleKey: problem is a seal signed under a later key than the supplied
	// one, proven by a key transition record. The seals stay unauthenticated.
	staleKey bool
}

// loadSeals reads and authenticates the seal row. Without a key the records
// are parsed but never trusted: their gaps are not stepped over, so a sealed
// chain reads BROKEN (fail closed) and the reason says a key is needed.
func loadSeals(ctx context.Context, db *DB, opts Options) (*loadedSeals, error) {
	val, found, err := db.GetSystemMetadata(ctx, auditSealsKey)
	if err != nil || !found {
		return &loadedSeals{}, err
	}
	recs, perr := ParseSeals(val)
	if perr != nil {
		return &loadedSeals{problem: perr.Error()}, nil
	}
	if len(opts.CheckpointKey) == 0 {
		return &loadedSeals{recs: recs, problem: "no --checkpoint-key-file was supplied, so the audit_seals record (accepted audit losses) cannot be authenticated"}, nil
	}
	for _, r := range recs {
		if !r.MACValid(opts.CheckpointKey) {
			stale, err := supersededKeyVersionBefore(ctx, db, opts.CheckpointKey, r.kid)
			if err != nil {
				return nil, err
			}
			if stale != "" {
				// Still unauthenticated, so still BROKEN: only the reason
				// changes, for a key a later key transition is proven to
				// have replaced (rotate-kek re-signs the seals, #4922).
				return &loadedSeals{recs: recs, staleKey: true, problem: fmt.Sprintf("seal #%d fails its signature under the supplied "+
					"checkpoint key: supplied checkpoint key is version %q, the instance signed with %q: re-export the key after "+
					"every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file", r.Seq, stale, r.kid)}, nil
			}
			return &loadedSeals{recs: recs, problem: fmt.Sprintf("seal #%d (claiming key version %q) fails its signature under the supplied checkpoint key (forged or altered, or the wrong key)", r.Seq, r.kid)}, nil
		}
	}
	return &loadedSeals{recs: recs, authenticated: true}, nil
}

// checkSealEvents applies the in-chain rules once the walk collected the seal
// events: every record has an event naming its digest (unless a sanctioned
// retention purge reached past its surviving head), and every event names a
// record. The caller ran the walk with authenticated seals.
func checkSealEvents(result *Result, s *loadedSeals) {
	named := map[string]uint64{}
	for _, e := range result.sealEvents {
		// An event names a record of its own kind only (a restart is named
		// by its genesis row, restart.go, never by one of these events).
		want := SealKindLoss
		if e.repair {
			want = SealKindRepair
		}
		if e.digest == "" || !slices.ContainsFunc(s.recs, func(r *Seal) bool { return r.Digest() == e.digest && r.kind() == want }) {
			what := "an accepted loss"
			if e.repair {
				what = "a row repair"
			}
			result.escalate(VerdictBroken, fmt.Sprintf("audit event #%d names %s the audit_seals record does not hold (the record was replaced)", e.id, what))
			return
		}
		named[e.digest] = e.id
	}
	for _, r := range s.recs {
		if _, ok := named[r.Digest()]; ok || r.IsRestart() {
			continue
		}
		if result.RetentionGap.Sanctioned && result.RetentionGap.RowID > r.After.HeadID+1 {
			continue
		}
		ev, what := auditSealEvent, "acceptance"
		if r.IsRepair() {
			ev, what = auditRepairEvent, "repair"
		}
		result.escalate(VerdictBroken, fmt.Sprintf("seal #%d has no in-chain %s event: the %s did not finish, or its event was removed", r.Seq, ev, what))
		return
	}
}

// checkRepairedRows mirrors internal/core.auditRepairedRowsProblem: every row
// an authenticated repair record names still carries the certified hash it was
// restored to; a row that is gone is accepted only inside a later accepted
// loss or below an authenticated retention anchor.
func checkRepairedRows(ctx context.Context, db *DB, result *Result, recs []*Seal) error {
	for i, r := range recs {
		if !r.IsRepair() {
			continue
		}
		for _, row := range r.Rows {
			hash, found, err := db.AuditEntryHashByID(ctx, row.ID)
			if err != nil {
				return err
			}
			id := row.ID
			switch {
			case found && hash != row.CertifiedHash:
				result.FirstBrokenID = &id
				result.escalate(VerdictBroken, fmt.Sprintf("audit event #%d, repaired by seal #%d to its certified hash, no longer carries it: the row was changed again after the repair", row.ID, r.Seq))
				return nil
			case found, sealsCover(recs, i+1, row.ID), result.retentionAnchorRowID != 0 && row.ID < result.retentionAnchorRowID:
				continue
			default:
				result.FirstBrokenID = &id
				result.escalate(VerdictBroken, fmt.Sprintf("audit event #%d, repaired by seal #%d, is missing: it was removed after the repair", row.ID, r.Seq))
				return nil
			}
		}
	}
	return nil
}

// sealsCover reports whether a missing row id lies inside a range a seal after
// the first k records accepted (a gap, or a truncation's lost tail).
func sealsCover(recs []*Seal, k int, id uint64) bool {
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

func summarizeSeals(recs []*Seal, opts Options, result *Result) []SealSummary {
	out := make([]SealSummary, len(recs))
	for i, r := range recs {
		out[i] = SealSummary{Seq: r.Seq, Kind: r.kind(), At: r.At, Operator: r.Operator, Reason: r.Reason, Evidence: r.Evidence,
			Gaps: r.Gaps, Truncated: r.Truncation != nil, LostEvents: r.LostEvents, Digest: r.Digest(),
			Anchor: checkSealAnchor(r, opts, result), Unpinned: r.Unpinned, Approver: r.Approver, Rows: r.Rows}
		if r.IsRestart() {
			out[i].Segment = r.Segment
		}
	}
	return out
}

// checkSealAnchor compares the anchor a seal names with the --anchor file of
// this run (nil when the seal names none). It reports; it never changes the
// verdict: the file is cross-checked against the live chain on its own
// (crossCheckExternalAnchor), and another file is no evidence against the
// seal. What is left unchecked is listed in what this run does not prove.
func checkSealAnchor(r *Seal, opts Options, result *Result) *SealAnchorCheck {
	if r.Anchor == nil {
		return nil
	}
	c := &SealAnchorCheck{Digest: strings.ToLower(r.Anchor.Digest), VerifiedAtAcceptance: r.Anchor.Verified}
	b := opts.ExternalAnchor
	got := strings.ToLower(opts.ExternalAnchorSHA256)
	switch {
	case b == nil || got == "":
		c.Check, c.Detail = SealAnchorNotSupplied, "not checked: pass that file with --anchor"
	case got != c.Digest:
		c.Check, c.Detail = SealAnchorDiffers, fmt.Sprintf("DIFFERS from the supplied --anchor (sha256 %s): that is another file", got)
	case !result.ExternalAnchor.Authenticated:
		c.Check, c.Detail = SealAnchorUnauthenticated,
			"matches the supplied --anchor, but the file did not authenticate (pass --checkpoint-key-file, or --tsa-roots for a timestamped file)"
	case !sealAnchorCovers(r, b.HeadID):
		c.Check, c.Detail = SealAnchorNotCovering, fmt.Sprintf(
			"matches the supplied --anchor, but it certifies the chain through #%d only: it was exported before the lost rows existed and does not cover the loss", b.HeadID)
	default:
		c.Check, c.Detail = SealAnchorMatches, "matches the supplied --anchor, which authenticates and covers the lost range"
	}
	return c
}

// sealAnchorCovers is accept-loss's coverage rule for --anchor
// (internal/core.auditLossAnchor): a head past the last surviving row before
// some gap, or past a truncation's surviving head.
func sealAnchorCovers(r *Seal, headID uint64) bool {
	if r.IsRestart() {
		return headID >= r.Closed.Tail.ID
	}
	for _, g := range r.Gaps {
		if headID > g.LastGoodID {
			return true
		}
	}
	return r.Truncation != nil && headID > r.Truncation.SurvivingHeadID
}
