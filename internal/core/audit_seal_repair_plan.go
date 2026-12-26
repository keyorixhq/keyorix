// audit_seal_repair_plan.go — the checks `keyorix-server admin audit
// repair-row` runs before it writes (ADR draft
// docs/adr-draft-audit-modified-row-repair.md §5.2) and the completion of a
// repair that stopped part way (--resume-seal, §5.3).
//
// PlanAuditRowRepair only reads. It refuses unless, for every id the operator
// named: the row exists and is not audit control evidence, not inside or on the
// edge of an earlier seal and not already repaired; a signed pin fixes its
// certified hash H (a pin on the row itself, or the next row's prev_hash under a
// pin further up with no sealed gap between); the operator's copy of the
// original recomputes to H; and, with every named row replaced by its original,
// the whole walk is clean. RepairAuditRows writes through ApplyAuditRowRepair
// (audit_seal_repair.go), or completes an unfinished repair record.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// AuditEntryHasher computes an audit row's canonical entry hash from prevHash
// (store.ComputeAuditEntryHash; core may not import the store).
type AuditEntryHasher func(e *models.AuditEvent, prevHash string) string

// AuditRowRepairRequest is what the operator gives repair-row.
type AuditRowRepairRequest struct {
	// IDs are the rows named with --modified-id.
	IDs []uint
	// Originals are the rows read from the --original copy, by id; Source
	// describes the copy and SourceDigest is its SHA-256.
	Originals    map[uint]*models.AuditEvent
	Source       string
	SourceDigest string
	Hash         AuditEntryHasher
	// Operator and Approver are two different typed names (not authenticated:
	// they do not prove two people took part); OSUser the host user.
	Operator, Approver, OSUser, Reason string
	Evidence                           string
	// ResumeSeal is the digest of the unfinished repair record the operator
	// read in the plan; without it a resume writes nothing.
	ResumeSeal string
}

// AuditRowFieldDiff is one field of a repaired row, as it is now and as the
// original holds it.
type AuditRowFieldDiff struct {
	Field, Current, Original string
}

// AuditRowRepairPlanRow is one row of a repair plan.
type AuditRowRepairPlanRow struct {
	ID            uint
	CertifiedHash string
	PinSource     string
	// Modified is the row as it is now; Original the proven original (nil on
	// a resume when the row already carries its certified hash: Restored).
	Modified, Original *models.AuditEvent
	Restored           bool
	Fields             []AuditRowFieldDiff
	// Kept lists the columns the entry hash does not cover where the copy
	// differs from the row (machine_identity_id): no copy proves them, so the
	// row keeps its current value and Original carries it too.
	Kept []AuditRowFieldDiff
}

// AuditRowRepairPlan is what repair-row will write, for the operator to
// confirm.
type AuditRowRepairPlan struct {
	Seq          int
	Rows         []AuditRowRepairPlanRow
	Source       string
	SourceDigest string
	// Resume: a repair stopped before it finished; this run completes it and
	// writes no new record, only when the request named ResumeDigest.
	Resume       bool
	ResumeDigest string

	req         AuditRowRepairRequest
	seal        *auditSeal
	resumeNamed bool
}

// RecordDigest is the digest of the record this plan completes ("" for a new
// repair: ApplyAuditRowRepair builds it).
func (p *AuditRowRepairPlan) RecordDigest() string {
	if p.Resume {
		return p.ResumeDigest
	}
	return ""
}

// Describe is the human summary the command prints before confirming.
func (p *AuditRowRepairPlan) Describe() []string {
	var out []string
	if p.Resume {
		out = append(out, fmt.Sprintf("Repair seal #%d was recorded but did not finish; this run completes it (no new record).", p.Seq),
			fmt.Sprintf("  recorded %s by %q, approved by %q (host user %q), reason %q", p.seal.At.UTC().Format(time.RFC3339), p.seal.Operator, p.seal.Approver, p.seal.OSUser, p.seal.Reason),
			"  If you did not start this repair, do not confirm: a resume you did not start is a rollback of the database until proven otherwise.",
			fmt.Sprintf("  record digest %s: completing it requires --resume-seal %s (nothing is written without it, even with --confirm)", p.ResumeDigest, p.ResumeDigest))
	} else {
		out = append(out, fmt.Sprintf("Repair seal #%d restores %d audit row(s) modified after they were written to their proven originals.", p.Seq, len(p.Rows)))
	}
	if p.Source != "" {
		out = append(out, fmt.Sprintf("  original copy: %s (sha256 %s)", p.Source, p.SourceDigest))
	}
	for _, r := range p.Rows {
		out = append(out, fmt.Sprintf("  audit event #%d: certified hash %s (%s)", r.ID, r.CertifiedHash, r.PinSource))
		if r.Restored {
			out = append(out, "    already carries its certified hash (restored before the stop)")
			continue
		}
		out = append(out, fmt.Sprintf("    current (modified) entry_hash %q, original recomputes to %s", shortHash(r.Modified.EntryHash), shortHash(r.CertifiedHash)))
		for _, d := range r.Fields {
			out = append(out, fmt.Sprintf("    %-20s current %s", d.Field, d.Current), fmt.Sprintf("    %-20s original %s", "", d.Original))
		}
		for _, d := range r.Kept {
			out = append(out, fmt.Sprintf("    %-20s kept %s: the copy holds %s, but the entry hash does not cover it, so the copy does not prove it", d.Field, d.Current, d.Original))
		}
	}
	out = append(out, "After this the chain reads REPAIRED (verify-audit exit 5, status repaired), never VALID: it was tampered with.",
		"The modified bytes are kept in the signed repair record; the original bytes go back into each row.")
	return out
}

// auditRepairFromLoss turns a preflight refusal into a repair refusal.
func auditRepairFromLoss(err error) error {
	if errors.Is(err, ErrAuditLossRefused) {
		return auditRepairRefused("%s", strings.TrimPrefix(err.Error(), ErrAuditLossRefused.Error()+": "))
	}
	return err
}

// PlanAuditRowRepair verifies first and returns what repair-row would write,
// or ErrAuditRowRepairRefused. It never writes.
func (c *KeyorixCore) PlanAuditRowRepair(ctx context.Context, req AuditRowRepairRequest) (*AuditRowRepairPlan, error) {
	if !c.AuditCheckpointsAvailable() {
		return nil, auditRepairRefused("no checkpoint signing key: storage.encryption must be enabled and the master key available")
	}
	if req.Hash == nil {
		return nil, auditRepairRefused("no entry-hash function")
	}
	op, ap := strings.TrimSpace(req.Operator), strings.TrimSpace(req.Approver)
	switch {
	case op == "" || ap == "" || strings.TrimSpace(req.Reason) == "" || !isSHA256Hex(strings.ToLower(req.Evidence)):
		return nil, auditRepairRefused("an operator, an approver, a reason and the evidence SHA-256 are required")
	case strings.EqualFold(op, ap):
		return nil, auditRepairRefused("the operator and the approver must be two different names (typed, not authenticated: they do not prove that two people took part)")
	}
	if why := AuditLossTextProblem(op, strings.TrimSpace(req.Reason)); why != "" {
		return nil, auditRepairRefused("%s", why)
	}
	if why := AuditLossTextProblem(ap, ""); why != "" {
		return nil, auditRepairRefused("%s", strings.Replace(why, "--operator", "--approver", 1))
	}
	f, err := c.auditLossPreflight(ctx)
	if err != nil {
		return nil, auditRepairFromLoss(err)
	}
	if f.resume {
		return c.planAuditRowRepairResume(ctx, f, req)
	}
	if req.ResumeSeal != "" {
		return nil, auditRepairRefused("--resume-seal names record %s, but no repair is unfinished: there is nothing to resume", req.ResumeSeal)
	}
	if !isSHA256Hex(strings.ToLower(req.SourceDigest)) {
		return nil, auditRepairRefused("the SHA-256 of the original copy is required")
	}
	ids := slices.Clone(req.IDs)
	slices.Sort(ids)
	if len(ids) == 0 {
		return nil, auditRepairRefused("name the modified row (--modified-id)")
	}
	if len(slices.Compact(ids)) != len(req.IDs) {
		return nil, auditRepairRefused("an id is named twice")
	}
	if id, why, err := c.auditRepairedRowsProblem(ctx, f.seals.recs); err != nil {
		return nil, err
	} else if why != "" {
		return nil, auditRepairRefused("%s: investigate that first (audit event #%d)", why, id)
	}
	rows := make([]AuditRowRepairPlanRow, 0, len(ids))
	for _, id := range ids {
		row, err := c.auditRepairCandidate(ctx, f, id, req)
		if err != nil {
			return nil, err
		}
		rows = append(rows, *row)
	}
	// The walk as it is must break at the first named row (a changed row) or
	// at the row after it (a row rewritten with a recomputed hash breaks the
	// link of the next one); a break before it is not named.
	cur, err := c.walkAuditChainGaps(ctx, storage.AuditChainSegment{Anchor: f.anchor}, f.seals.gaps())
	if err != nil {
		return nil, err
	}
	if cur.Valid {
		return nil, auditRepairRefused("the audit chain verifies: audit event #%d is not where it breaks, there is nothing to repair", ids[0])
	}
	if at := walkBrokenAt(cur); at < ids[0] {
		return nil, auditRepairRefused("the walk breaks at audit event #%d, before the first row named (#%d) (%s): name every modified row, or investigate", at, ids[0], cur.Reason)
	}
	if err := c.auditRepairPins(ctx, f, rows, req.Hash); err != nil {
		return nil, err
	}
	if _, err := c.auditRepairWalkOriginals(ctx, f, rows); err != nil {
		return nil, err
	}
	for i := range rows {
		rows[i].Fields = auditRowFieldDiffs(rows[i].Modified, rows[i].Original)
	}
	return &AuditRowRepairPlan{Seq: len(f.seals.recs) + 1, Rows: rows, Source: req.Source, SourceDigest: strings.ToLower(req.SourceDigest), req: req}, nil
}

func walkBrokenAt(v *storage.AuditChainVerification) uint {
	if v.FirstBrokenID == nil {
		return 0
	}
	return *v.FirstBrokenID
}

// auditRepairCandidate checks id on its own: present, not control evidence,
// not inside or on the edge of an earlier seal, not already repaired, and an
// original for it in the copy that differs from the row.
func (c *KeyorixCore) auditRepairCandidate(ctx context.Context, f *auditLossFindings, id uint, req AuditRowRepairRequest) (*AuditRowRepairPlanRow, error) {
	if f.anchor != nil && id <= f.anchor.RowID {
		return nil, auditRepairRefused("audit event #%d is at or below the retention re-anchor (#%d): a purged row or the anchor row is not repaired by this command", id, f.anchor.RowID)
	}
	for _, r := range f.seals.recs {
		if r.isRepair() && slices.ContainsFunc(r.Rows, func(x AuditSealRepairRow) bool { return x.ID == id }) {
			return nil, auditRepairRefused("audit event #%d was already repaired by seal #%d: a later change of it is a new break, and a row is repaired once; investigate", id, r.Seq)
		}
		for _, g := range r.Gaps {
			if id >= g.LastGoodID && id <= g.ResumeID {
				return nil, auditRepairRefused("audit event #%d is inside or on the edge of the loss seal #%d accepted (rows #%d to #%d): the seal pins it, a repair does not reach it", id, r.Seq, g.LastGoodID, g.ResumeID)
			}
		}
		if t := r.Truncation; t != nil && id >= t.SurvivingHeadID && id <= t.CertifiedHeadID {
			return nil, auditRepairRefused("audit event #%d is inside or on the edge of the truncation seal #%d accepted: the seal pins it, a repair does not reach it", id, r.Seq)
		}
	}
	row, err := c.auditEventByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, auditRepairRefused("audit event #%d is missing: a lost row is not a modified one (see admin audit accept-loss)", id)
	}
	orig := req.Originals[id]
	switch {
	case strings.HasPrefix(row.EventType, auditControlTypePrefix):
		return nil, auditRepairRefused("audit event #%d is audit control evidence (%s): it is never repaired by this command", id, row.EventType)
	case orig == nil:
		return nil, auditRepairRefused("the original copy holds no audit event #%d", id)
	case orig.ID != id:
		return nil, auditRepairRefused("the original copy's row for #%d carries id %d", id, orig.ID)
	case strings.HasPrefix(orig.EventType, auditControlTypePrefix):
		return nil, auditRepairRefused("audit event #%d is audit control evidence in the original copy (%s): it is never repaired by this command", id, orig.EventType)
	}
	o := *orig
	return &AuditRowRepairPlanRow{ID: id, Modified: row, Original: &o, Kept: keepUnprovenColumns(&o, row)}, nil
}

// keepUnprovenColumns sets o's machine_identity_id to the current row's when o
// is a legacy (NULL hash_version) row, whose entry hash does not cover it
// (store.ComputeAuditEntryHash): the hash match proves every other column of
// the copy, never this one, so a repair does not write it (request_id
// likewise; it is never read from a copy). It returns the copy's value when it
// differs, for the plan. A versioned original keeps its own value: hash
// version 3 covers it, so the proof below proves it too.
func keepUnprovenColumns(o, row *models.AuditEvent) []AuditRowFieldDiff {
	if o.HashVersion != nil {
		return nil
	}
	uptr := func(p *uint) string {
		if p == nil {
			return "null"
		}
		return strconv.FormatUint(uint64(*p), 10)
	}
	cur, copied := uptr(row.MachineIdentityID), uptr(o.MachineIdentityID)
	o.MachineIdentityID = row.MachineIdentityID
	if cur == copied {
		return nil
	}
	return []AuditRowFieldDiff{{Field: "machine_identity_id", Current: cur, Original: copied}}
}

// auditRepairNext is the row after id (nil at the head).
func (c *KeyorixCore) auditRepairNext(ctx context.Context, id uint) (*models.AuditEvent, error) {
	evs, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{AfterID: &id, Ascending: true, PageSize: 1, Count: storage.AuditCountNone})
	if err != nil || len(evs) == 0 {
		return nil, err
	}
	return evs[0], nil
}

// auditRepairPins fixes each row's certified hash from a signed pin and
// checks the original recomputes to it. Every pin on a row that is not named
// must still match it: a pinned row rewritten and not named is a second break.
// Of the pins above a row, the lowest with no sealed gap between them counts
// (a gap's pinned resume row does not depend on the row before the gap).
func (c *KeyorixCore) auditRepairPins(ctx context.Context, f *auditLossFindings, rows []AuditRowRepairPlanRow, hash AuditEntryHasher) error {
	w, _, err := c.auditLossWitness(f)
	if err != nil {
		return auditRepairFromLoss(err)
	}
	pins, err := c.auditLossPins(ctx, f, &AuditLossPlan{Witness: w})
	if err != nil {
		return err
	}
	named := map[uint]*AuditRowRepairPlanRow{}
	for i := range rows {
		named[rows[i].ID] = &rows[i]
	}
	for _, p := range pins {
		if r, ok := named[p.ID]; ok {
			if got := hash(r.Original, r.Original.PrevHash); got != p.Hash {
				return auditRepairRefused("%s certifies audit event #%d with hash %s, and the original copy recomputes to %s: this copy is not the original either", p.Source, p.ID, shortHash(p.Hash), shortHash(got))
			}
			continue
		}
		cur, found, err := c.storage.AuditEntryHashByID(ctx, p.ID)
		if err != nil {
			return err
		}
		if found && cur != p.Hash {
			return auditRepairRefused("audit event #%d differs from the hash %s certified (hash %s, now %s) and is not named: name every modified row (--modified-id), or investigate", p.ID, p.Source, shortHash(p.Hash), shortHash(cur))
		}
	}
	gaps := f.seals.gaps()
	for i := range rows {
		r := &rows[i]
		var best *auditLossPin
		for k := range pins {
			p := &pins[k]
			if p.ID < r.ID || slices.ContainsFunc(gaps, func(g sealedGap) bool { return g.ResumeID > r.ID && g.ResumeID <= p.ID }) {
				continue
			}
			if _, gone := named[p.ID]; !gone {
				if _, found, err := c.storage.AuditEntryHashByID(ctx, p.ID); err != nil {
					return err
				} else if !found {
					continue
				}
			}
			if best == nil || p.ID < best.ID {
				best = p
			}
		}
		if best == nil {
			return auditRepairRefused("no signed checkpoint, high-water mark, anchor, state or seal certifies audit event #%d or a row after it that links to it: its original hash cannot be proven, so the row is not repaired (the options of docs/operator/audit-chain-break-runbook.md §7 remain)", r.ID)
		}
		if best.ID == r.ID {
			r.CertifiedHash = best.Hash
			r.PinSource = best.Source
		} else {
			next, err := c.auditRepairNext(ctx, r.ID)
			if err != nil {
				return err
			}
			if next == nil {
				return auditRepairRefused("audit event #%d has no row after it", r.ID)
			}
			prev := next.PrevHash
			if n, ok := named[next.ID]; ok {
				prev = n.Original.PrevHash
			}
			r.CertifiedHash = prev
			r.PinSource = fmt.Sprintf("%s (certifies #%d; audit event #%d's prev_hash links to it)", best.Source, best.ID, next.ID)
		}
		if !isSHA256Hex(r.CertifiedHash) {
			return auditRepairRefused("audit event #%d: the certified hash is not a SHA-256 (%q)", r.ID, r.CertifiedHash)
		}
		if got := hash(r.Original, r.Original.PrevHash); got != r.CertifiedHash {
			return auditRepairRefused("the original copy of audit event #%d recomputes to %s, not to the certified hash %s (%s): this copy is not the original either", r.ID, shortHash(got), shortHash(r.CertifiedHash), r.PinSource)
		}
		r.Original.EntryHash = r.CertifiedHash
		if auditRowContentOf(r.Original) == auditRowContentOf(r.Modified) {
			return auditRepairRefused("audit event #%d is identical to its original: nothing to repair", r.ID)
		}
	}
	return nil
}

// auditRepairWalkOriginals walks the whole chain (every sealed gap stepped
// over) with each row in rows that still needs it replaced by its original,
// without writing: the rows before each one must end on the original's
// prev_hash, and the row after it must link to its certified hash. It returns
// the count and head of the walk, or a refusal naming the next break.
func (c *KeyorixCore) auditRepairWalkOriginals(ctx context.Context, f *auditLossFindings, rows []AuditRowRepairPlanRow) (*storage.AuditChainVerification, error) {
	gaps := f.seals.gaps()
	out := &storage.AuditChainVerification{Valid: true}
	refuse := func(id uint, why string) error {
		return auditRepairRefused("with the named rows replaced by their originals the walk still breaks at audit event #%d (%s): name every modified row, or investigate", id, why)
	}
	seg := storage.AuditChainSegment{Anchor: f.anchor}
	headID, headHash, skipPre := uint(0), "", false
	for _, r := range rows {
		if r.Restored {
			continue
		}
		if !skipPre {
			pre := seg
			pre.ThroughID = r.ID - 1
			v, err := c.walkAuditChainGaps(ctx, pre, gaps)
			if err != nil {
				return nil, err
			}
			if !v.Valid {
				return nil, refuse(walkBrokenAt(v), v.Reason)
			}
			out.ChainedEvents += v.ChainedEvents
			headID, headHash = v.HeadID, v.HeadHash
		}
		if r.Original.PrevHash != headHash {
			return nil, refuse(r.ID, fmt.Sprintf("the original's prev_hash does not link to audit event #%d", headID))
		}
		out.ChainedEvents++
		headID, headHash = r.ID, r.CertifiedHash
		next, err := c.auditRepairNext(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		if next == nil {
			out.HeadID, out.HeadHash = headID, headHash
			return out, nil
		}
		if skipPre = slices.ContainsFunc(rows, func(x AuditRowRepairPlanRow) bool { return x.ID == next.ID && !x.Restored }); skipPre {
			continue
		}
		if next.PrevHash != r.CertifiedHash {
			return nil, refuse(next.ID, fmt.Sprintf("its prev_hash does not link to the certified hash of audit event #%d", r.ID))
		}
		seg = storage.AuditChainSegment{AfterID: next.ID, SeedHash: next.EntryHash}
		out.ChainedEvents++ // the seed row, checked but not counted by the walk
		headID, headHash = next.ID, next.EntryHash
	}
	v, err := c.walkAuditChainGaps(ctx, seg, gaps)
	if err != nil {
		return nil, err
	}
	if !v.Valid {
		return nil, refuse(walkBrokenAt(v), v.Reason)
	}
	out.ChainedEvents += v.ChainedEvents
	out.HeadID, out.HeadHash = v.HeadID, v.HeadHash
	if out.HeadID == 0 {
		out.HeadID, out.HeadHash = headID, headHash
	}
	return out, nil
}

// auditRowFieldDiffs lists the fields where the modified row and the
// original differ.
func auditRowFieldDiffs(m, o *models.AuditEvent) []AuditRowFieldDiff {
	if m == nil || o == nil {
		return nil
	}
	uptr := func(p *uint) string {
		if p == nil {
			return "null"
		}
		return strconv.FormatUint(uint64(*p), 10)
	}
	bptr := func(p *bool) string {
		if p == nil {
			return "null"
		}
		return strconv.FormatBool(*p)
	}
	pairs := []struct{ name, cur, orig string }{
		{"event_type", strconv.Quote(m.EventType), strconv.Quote(o.EventType)},
		{"user_id", uptr(m.UserID), uptr(o.UserID)},
		{"secret_node_id", uptr(m.SecretNodeID), uptr(o.SecretNodeID)},
		{"project_id", uptr(m.ProjectID), uptr(o.ProjectID)},
		{"ip_address", strconv.Quote(m.IPAddress), strconv.Quote(o.IPAddress)},
		{"description", strconv.Quote(m.Description), strconv.Quote(o.Description)},
		{"success", bptr(m.Success), bptr(o.Success)},
		{"event_time", m.EventTime.UTC().Format(time.RFC3339Nano), o.EventTime.UTC().Format(time.RFC3339Nano)},
		{"diff", strconv.Quote(m.Diff), strconv.Quote(o.Diff)},
		{"impersonated_by", uptr(m.ImpersonatedBy), uptr(o.ImpersonatedBy)},
		{"acting_as", uptr(m.ActingAs), uptr(o.ActingAs)},
		{"impersonation", strconv.FormatBool(m.Impersonation), strconv.FormatBool(o.Impersonation)},
		{"actor_type", strconv.Quote(m.ActorType), strconv.Quote(o.ActorType)},
		{"machine_identity_id", uptr(m.MachineIdentityID), uptr(o.MachineIdentityID)},
		{"prev_hash", strconv.Quote(m.PrevHash), strconv.Quote(o.PrevHash)},
		{"entry_hash", strconv.Quote(m.EntryHash), strconv.Quote(o.EntryHash)},
	}
	var out []AuditRowFieldDiff
	for _, p := range pairs {
		if p.cur != p.orig {
			out = append(out, AuditRowFieldDiff{Field: p.name, Current: p.cur, Original: p.orig})
		}
	}
	return out
}

// planAuditRowRepairResume plans the completion of the unfinished newest
// record: an accept-loss record is refused (that command completes it); a
// repair record is completed only when the walk with its rows' originals is
// clean and nothing certified under it is gone.
func (c *KeyorixCore) planAuditRowRepairResume(ctx context.Context, f *auditLossFindings, req AuditRowRepairRequest) (*AuditRowRepairPlan, error) {
	last := f.seals.recs[len(f.seals.recs)-1]
	if !last.isRepair() {
		return nil, auditRepairRefused("seal #%d is an accepted loss that did not finish: complete it with admin audit accept-loss first", last.Seq)
	}
	digest := last.digest()
	ids := make([]uint, len(last.Rows))
	for i, r := range last.Rows {
		ids[i] = r.ID
	}
	if len(req.IDs) > 0 && !sameIDs(req.IDs, ids) {
		return nil, auditRepairRefused("repair seal #%d was recorded for audit events %v but did not finish: re-run with --modified-id for exactly those (or none) to complete it", last.Seq, ids)
	}
	if req.ResumeSeal != "" && !strings.EqualFold(req.ResumeSeal, digest) {
		return nil, auditRepairRefused("--resume-seal %s does not name the unfinished repair seal #%d (record digest %s): run without --resume-seal, read the plan, then pass the digest it prints", req.ResumeSeal, last.Seq, digest)
	}
	plan := &AuditRowRepairPlan{Seq: last.Seq, Resume: true, ResumeDigest: digest, seal: last, resumeNamed: req.ResumeSeal != "", req: req,
		Source: req.Source, SourceDigest: strings.ToLower(req.SourceDigest)}
	for _, rr := range last.Rows {
		row, err := c.auditEventByID(ctx, rr.ID)
		if err != nil {
			return nil, err
		}
		if row == nil {
			return nil, auditRepairRefused("audit event #%d, named by the unfinished repair seal #%d, is missing: investigate", rr.ID, last.Seq)
		}
		pr := AuditRowRepairPlanRow{ID: rr.ID, CertifiedHash: rr.CertifiedHash, PinSource: rr.PinSource, Modified: row}
		if row.EntryHash == rr.CertifiedHash && req.Hash(row, row.PrevHash) == rr.CertifiedHash {
			pr.Restored = true
			plan.Rows = append(plan.Rows, pr)
			continue
		}
		content, err := auditRowContentJSON(row)
		if err != nil {
			return nil, err
		}
		if auditDigest(content) != rr.ModifiedDigest {
			return nil, auditRepairRefused("audit event #%d is neither its certified original nor the modified bytes repair seal #%d recorded: it changed again since; investigate", rr.ID, last.Seq)
		}
		orig := req.Originals[rr.ID]
		switch {
		case orig == nil:
			return nil, auditRepairRefused("audit event #%d is not restored yet: pass the original copy repair seal #%d recorded (--original, sha256 %s)", rr.ID, last.Seq, rr.OriginalSourceDigest)
		case !strings.EqualFold(req.SourceDigest, rr.OriginalSourceDigest):
			return nil, auditRepairRefused("repair seal #%d recorded the original copy sha256 %s; --original is sha256 %s: pass the copy the record names", last.Seq, rr.OriginalSourceDigest, strings.ToLower(req.SourceDigest))
		case orig.ID != rr.ID || req.Hash(orig, orig.PrevHash) != rr.CertifiedHash:
			return nil, auditRepairRefused("the original copy of audit event #%d does not recompute to the certified hash repair seal #%d recorded", rr.ID, last.Seq)
		}
		o := *orig
		o.EntryHash = rr.CertifiedHash
		pr.Kept = keepUnprovenColumns(&o, row)
		pr.Original = &o
		pr.Fields = auditRowFieldDiffs(row, &o)
		plan.Rows = append(plan.Rows, pr)
	}
	v, err := c.auditRepairWalkOriginals(ctx, f, plan.Rows)
	if err != nil {
		return nil, err
	}
	if id, why, err := c.auditRepairedRowsProblem(ctx, f.seals.recs[:len(f.seals.recs)-1]); err != nil {
		return nil, err
	} else if why != "" {
		return nil, auditRepairRefused("%s: investigate before completing repair seal #%d (audit event #%d)", why, last.Seq, id)
	}
	// Nothing certified under this record (its own half-written checkpoint or
	// mark, or a server's since) may be gone: a repair removes no row.
	certs, err := c.auditLossSealedCertifications(ctx, f, last)
	if err != nil {
		return nil, auditRepairFromLoss(err)
	}
	survivors := v.ChainedEvents + anchorPurgedEvents(f.anchor)
	for _, cert := range certs {
		if cert.Events > survivors {
			return nil, auditRepairRefused("%s certifies %d events through #%d under repair seal #%d, only %d remain: rows were removed since; investigate", cert.Source, cert.Events, cert.HeadID, last.Seq, survivors)
		}
		if cert.HeadID == 0 || (f.anchor != nil && cert.HeadID < f.anchor.RowID) {
			continue
		}
		hash, found, err := c.storage.AuditEntryHashByID(ctx, cert.HeadID)
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(plan.Rows, func(r AuditRowRepairPlanRow) bool { return r.ID == cert.HeadID }); i >= 0 {
			hash, found = plan.Rows[i].CertifiedHash, true
		}
		if !found || hash != cert.HeadHash {
			return nil, auditRepairRefused("audit event #%d, certified by %s under repair seal #%d, is missing or rewritten: investigate", cert.HeadID, cert.Source, last.Seq)
		}
	}
	return plan, nil
}

// AuditRowFromContent is the audit row c describes (the inverse of the
// canonical form a repair record keeps; event_time in UTC).
func AuditRowFromContent(c AuditRowContent) *models.AuditEvent {
	return &models.AuditEvent{ID: c.ID, EventType: c.EventType, UserID: c.UserID, SecretNodeID: c.SecretNodeID, ProjectID: c.ProjectID,
		IPAddress: c.IPAddress, Description: c.Description, Success: c.Success, EventTime: time.UnixMicro(c.EventTimeMicros).UTC(), Diff: c.Diff,
		ImpersonatedBy: c.ImpersonatedBy, ActingAs: c.ActingAs, Impersonation: c.Impersonation, ActorType: c.ActorType,
		MachineIdentityID: c.MachineIdentityID, PrevHash: c.PrevHash, EntryHash: c.EntryHash, HashVersion: c.HashVersion}
}

// auditRowContentJSON is e's canonical form as a repair record keeps it.
func auditRowContentJSON(e *models.AuditEvent) (string, error) {
	b, err := json.Marshal(auditRowContentOf(e))
	return string(b), err
}

// RepairAuditRows writes plan (from PlanAuditRowRepair in the same process,
// under the same exclusive lock): a new repair through ApplyAuditRowRepair, or
// the rest of an unfinished one, each step skipped when already done.
func (c *KeyorixCore) RepairAuditRows(ctx context.Context, plan *AuditRowRepairPlan, restore AuditRowRestorer) (*AuditRowRepairResult, error) {
	if plan == nil || restore == nil {
		return nil, auditRepairRefused("no plan")
	}
	if !plan.Resume {
		req := &AuditRowRepair{Operator: plan.req.Operator, Approver: plan.req.Approver, OSUser: plan.req.OSUser, Reason: plan.req.Reason, Evidence: plan.req.Evidence}
		for _, r := range plan.Rows {
			req.Rows = append(req.Rows, AuditRowRepairRow{CertifiedHash: r.CertifiedHash, PinSource: r.PinSource, Modified: r.Modified, Original: r.Original,
				OriginalSourceDigest: plan.SourceDigest})
		}
		return c.ApplyAuditRowRepair(ctx, req, restore)
	}
	if !plan.resumeNamed {
		return nil, auditRepairRefused("nothing was written: this run would complete the unfinished repair seal #%d, recorded by %q; read its plan and, only if you started that repair, re-run with --resume-seal %s",
			plan.Seq, plan.seal.Operator, plan.ResumeDigest)
	}
	res := &AuditRowRepairResult{Seq: plan.Seq, Digest: plan.ResumeDigest}
	err := c.storage.WithAuditCheckpointLock(ctx, func(ctx context.Context) error {
		set, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if (set.problem != "" && !set.pending) || len(set.recs) != plan.Seq || set.recs[plan.Seq-1].digest() != plan.ResumeDigest {
			return fmt.Errorf("repair-row: the seal record changed since the plan was made (seal #%d is no longer record %s); nothing was written, re-run and read the new plan", plan.Seq, plan.ResumeDigest)
		}
		last := set.recs[len(set.recs)-1]
		for _, r := range plan.Rows {
			if r.Restored {
				continue
			}
			if err := restore(ctx, r.Original); err != nil {
				return fmt.Errorf("repair-row: restore audit event #%d (the repair stays incomplete and reads broken): %w", r.ID, err)
			}
			hash, found, err := c.storage.AuditEntryHashByID(ctx, r.ID)
			if err != nil {
				return err
			}
			if !found || hash != r.CertifiedHash {
				return fmt.Errorf("repair-row: audit event #%d does not carry its certified hash after the restore (the repair stays incomplete and reads broken)", r.ID)
			}
		}
		if err := c.sealHook("row"); err != nil {
			return err
		}
		// The head the record named must still be there with its hash: a row
		// removed since would be sealed over unrecorded.
		pin := AuditSealCount{HeadID: last.After.HeadID, HeadHash: last.After.HeadHash}
		if why, err := c.auditSealPinProblem(ctx, pin); err != nil {
			return err
		} else if why != "" {
			return fmt.Errorf("repair-row: the audit chain changed since the repair record was written: %s; the repair stays incomplete and reads broken: investigate", why)
		}
		if set.pending {
			if !c.writeAuditEventFull(ctx, auditRepairEvent, nil, nil, nil, "", auditSealEventText(last)) {
				return fmt.Errorf("repair-row: the in-chain %s event could not be appended (the repair stays incomplete and reads broken; re-run)", auditRepairEvent)
			}
			if err := c.sealHook("event"); err != nil {
				return err
			}
			if set, err = c.loadAuditSeals(ctx); err != nil {
				return err
			}
		}
		if set.problem != "" {
			return fmt.Errorf("repair-row: the seal record does not verify after completing it: %s", set.problem)
		}
		cp, hw, err := c.resealAuditCheckpoint(ctx, true, pin)
		if err != nil {
			return err
		}
		res.Checkpoint, res.HighWater = cp, hw
		if err := c.sealHook("high-water"); err != nil {
			return err
		}
		st, _, err := c.loadAuditVerifyStateUnobserved(ctx)
		if err != nil {
			return err
		}
		return c.saveSealedAuditVerifyState(ctx, last.Seq, append(auditRepairAccepted(last), auditLossAccepted(st, nil, nil)...), cp)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// auditRepairAccepted is what a repair record clears from the state.
func auditRepairAccepted(r *auditSeal) []AuditSealAccepted {
	out := make([]AuditSealAccepted, 0, len(r.Rows))
	for _, row := range r.Rows {
		out = append(out, AuditSealAccepted{What: "walk", Reason: auditRepairAcceptedReason(row.ID)})
	}
	return out
}

func auditRepairAcceptedReason(id uint) string {
	return fmt.Sprintf("audit event #%d's recorded entry_hash does not match the row's contents (the row was changed after it was written; restored to its certified original)", id)
}
