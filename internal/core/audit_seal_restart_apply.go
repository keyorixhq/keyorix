package core

// Writing a segment restart (ADR-134 §4.4, AUDIT-RESTART-CMD-2), for the
// offline `keyorix-server admin audit restart-chain --confirm` and
// `--resume-seal`. The command plans with the offline verifier
// (auditverify.PlanRestart) and signs the v 3 record; this file writes it:
//
//  1. the record and the new segment's genesis row in one transaction (the
//     store's writer, passed in: no storage interface carries it);
//  2. a fresh checkpoint over the new segment's head, the high-water mark and
//     the SQLite witness, bound to the seal list with the record;
//  3. the anchor publication (a failure is returned for the command to print
//     as a WARNING, as accept-loss does);
//  4. the verification state, the closed segment's breaks in its accepted
//     list (kind restart).
//
// A failure after step 1 leaves the restart unfinished: the state is behind
// the seal list, or the newest checkpoint is not signed under it, and the
// chain reads broken naming the --resume-seal digest
// (auditVerifyStateSealProblem). ResumeAuditSegmentRestart does steps 2-4
// again over the current head.

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrAuditRestartRefused marks a segment restart write or resume refused
// before anything was written.
var ErrAuditRestartRefused = errors.New("segment restart refused")

func auditRestartRefused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrAuditRestartRefused, fmt.Sprintf(format, args...))
}

// AuditSegmentRestartIncomplete is the error of a segment restart, or of its
// resume, that stopped after the record was written (ADR-134 §4.4 steps 2-4,
// §10.2 row 10): the restart is unfinished, the chain reads broken, and
// --resume-seal Digest completes it.
type AuditSegmentRestartIncomplete struct {
	Seq    int
	Digest string
	Err    error
}

func (e *AuditSegmentRestartIncomplete) Error() string {
	return fmt.Sprintf("%v; segment restart seal #%d (record %s) is unfinished: the chain reads broken until --resume-seal %s completes it",
		e.Err, e.Seq, e.Digest, e.Digest)
}

func (e *AuditSegmentRestartIncomplete) Unwrap() error { return e.Err }

// AuditSegmentRestartWrite is step 1 of a segment restart: swap the
// audit_seals row from OldSeals (OldFound: it existed) to NewSeals and insert
// the genesis row of Segment, bound to DeploymentID and RecordDigest, at At.
type AuditSegmentRestartWrite struct {
	OldSeals     string
	OldFound     bool
	NewSeals     string
	DeploymentID string
	Segment      int
	RecordDigest string
	At           time.Time
}

// AuditSegmentRestartWriter writes step 1 in one transaction and returns the
// genesis row's id: the local store's AppendAuditSegmentRestart.
type AuditSegmentRestartWriter func(ctx context.Context, w AuditSegmentRestartWrite) (uint, error)

// AuditSegmentRestartResult is what a segment restart (or its resume) wrote.
type AuditSegmentRestartResult struct {
	Seq        int
	Digest     string
	Segment    int
	ClosedFrom uint
	ClosedTail uint
	FirstBreak uint
	// GenesisID is the genesis row's id when this run wrote it (0 on resume).
	GenesisID  uint
	Checkpoint *models.AuditCheckpoint
	HighWater  string
	// AnchorPath is the published anchor (audit.anchor_publication.dir);
	// AnchorProblem why it was not published. Both "" when publication is off.
	AnchorPath    string
	AnchorProblem string
	// CompletionID is the in-chain auditRestartCompletedEvent that records
	// the completion; CompletionProblem why it could not be appended (the
	// restart stands, its completion is then unrecorded).
	CompletionID      uint
	CompletionProblem string
}

// auditRestartCompletedEvent records, in the chain, that a segment restart
// completed (step 4 saved) and how: by the --confirm run that wrote it, or
// resumed with --resume-seal and which digest. Its description names the
// record digest (auditSealEventDigestRE), so a later diagnosis can tell a
// completed restart put back from one that never finished.
const auditRestartCompletedEvent = "system.audit_chain_restart_completed"

// auditRestartCompletedText is the description of the completion event of
// restart rec, certified by checkpoint cp.
func auditRestartCompletedText(rec *auditSeal, cp *models.AuditCheckpoint, resume bool) string {
	how := "completed by restart-chain --confirm"
	if resume {
		how = "resumed with restart-chain --resume-seal " + rec.digest()
	}
	return fmt.Sprintf("segment restart completed: seal #%d (record %s) closed segment %d (#%d..#%d), certified by checkpoint #%d through #%d; %s",
		rec.Seq, rec.digest(), rec.Segment-1, rec.Closed.From.ID, rec.Closed.Tail.ID, cp.ID, cp.HeadID, how)
}

// AuditSegmentRestartPending describes an unfinished segment restart: the
// newest seal record is a restart whose steps 2-4 did not all complete.
// NewSegmentBroken: the chain does not walk cleanly from its genesis row, so
// only a new record over it can end the alarm (ADR-134 §10.2 row 15).
type AuditSegmentRestartPending struct {
	Seq              int
	Digest           string
	Segment          int
	NewSegmentBroken bool
	Reason           string
	// CompletedAt is the auditRestartCompletedEvent recording that this
	// restart did complete (0 = none): its verification state was put back
	// or removed since, not left unfinished by the command.
	CompletedAt uint
}

// AuditSegmentRestartUnfinished reports the unfinished segment restart, or
// nil. A seal list that cannot be trusted is refused.
func (c *KeyorixCore) AuditSegmentRestartUnfinished(ctx context.Context) (*AuditSegmentRestartPending, error) {
	if !c.AuditCheckpointsAvailable() {
		return nil, auditRestartRefused("the checkpoint signing key is not loaded")
	}
	var out *AuditSegmentRestartPending
	err := c.storage.WithAuditCheckpointLock(auditRestartCompleting(ctx), func(ctx context.Context) error {
		set, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if set.problem != "" {
			return auditRestartRefused("the audit seal record cannot be trusted (%s): a segment restart record that does not authenticate is not resumable, restore a backup", set.problem)
		}
		out, err = c.auditRestartPending(ctx, set)
		return err
	})
	return out, err
}

// auditRestartPending is AuditSegmentRestartUnfinished under the lock, for an
// authenticated set.
func (c *KeyorixCore) auditRestartPending(ctx context.Context, set *auditSealSet) (*AuditSegmentRestartPending, error) {
	n := len(set.recs)
	if n == 0 || !set.recs[n-1].isRestart() {
		return nil, nil
	}
	last := set.recs[n-1]
	if err := c.bindAuditRestartDeployment(ctx, last); err != nil {
		return nil, err
	}
	unfinished, err := c.auditRestartStepsMissing(ctx, last)
	if err != nil || !unfinished {
		return nil, err
	}
	p := &AuditSegmentRestartPending{Seq: last.Seq, Digest: last.digest(), Segment: last.Segment}
	if p.CompletedAt, err = c.auditRestartCompletedAt(ctx, last); err != nil {
		return nil, err
	}
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := c.walkAuditChainRacingPurge(ctx, storage.AuditChainSegment{Anchor: anchor})
	if err != nil {
		return nil, err
	}
	if !v.Valid {
		p.NewSegmentBroken, p.Reason = true, v.Reason
	}
	return p, nil
}

// auditRestartStepsMissing: after step 1, the authentic verification state
// does not hold the accepted entry step 4 writes for rec (kind restart,
// naming its digest). Step 4 is written last, so a complete restart has it.
// A count of seals is not enough: a server that starts in between and records
// the BROKEN walk saves a state under every seal, and with no earlier state
// row nothing marks it as saved before the restart. Such a save copies the
// accepted list it loaded, so it never adds the entry. The newest checkpoint
// is not consulted: a server signs its own under its binding, which carries
// no deployment id until DEPLOYBIND-2.
//
// #6098: only a state that can be continued says that. A row that is missing
// although the chain records that one exists, that does not decode or
// authenticate, or that carries a discontinuity other than this restart's own
// is a verification-state discontinuity, and reading it as an unfinished
// restart hid that sticky alarm behind a --resume-seal that then accepted it
// quietly. The state loader (loadAuditVerifyStateUnobserved) raises it.
func (c *KeyorixCore) auditRestartStepsMissing(ctx context.Context, rec *auditSeal) (bool, error) {
	val, found, err := c.storage.GetSystemMetadata(ctx, auditVerifyStateKey)
	if err != nil {
		return false, err
	}
	if !found {
		if c.auditVerifyGenSeen.Load() > 0 {
			return false, nil
		}
		ev, err := c.scanAuditVerifyEvidence(ctx)
		if err != nil {
			return false, err
		}
		return ev.marker == 0 && ev.discontinuity == 0, nil
	}
	s, _, _, err := c.decodeAuditVerifyStateCarried(ctx, val)
	if err != nil || s == nil {
		return false, err
	}
	if d := s.Discontinuity; d != nil && !(d.Kind == auditDiscSeal && strings.Contains(d.Reason, rec.digest())) {
		return false, nil
	}
	return !auditRestartAcceptedIn(s.Accepted, rec), nil
}

// auditRestartResumeLowerProblem says why a resume would certify less than
// is already certified under the current seal list ("" when it would not):
// a signed checkpoint row or the high-water mark that verifies under the
// current binding counts more events, or a later head, than the walk v now
// finds (#6098: a truncated tail of the current segment was re-certified at
// the lower count; the witness file was the only check, and PostgreSQL never
// has one). Every checkpoint row is read, not only the newest: a writer
// without the key can insert a newer row that does not authenticate and
// delete the high-water mark, and the authenticated row behind them still
// certifies the removed tail.
func (c *KeyorixCore) auditRestartResumeLowerProblem(ctx context.Context, v *storage.AuditChainVerification, anchor *storage.AuditChainAnchor) (string, error) {
	events := v.ChainedEvents + anchorPurgedEvents(anchor)
	lower := func(cert *models.AuditCheckpoint) string {
		if cert.ChainedEvents <= events && cert.HeadID <= v.HeadID {
			return ""
		}
		return fmt.Sprintf("%s certifies %d events through audit event #%d under the current seal list, but the chain now holds %d through #%d: rows it certified were removed",
			auditBaseLabel(cert), cert.ChainedEvents, cert.HeadID, events, v.HeadID)
	}
	hw, err := c.authenticatedHighWaterBase(ctx)
	if err != nil {
		return "", err
	}
	if hw != nil {
		if why := lower(hw); why != "" {
			return why, nil
		}
	}
	for after := uint(0); ; {
		page, err := c.storage.ListAuditCheckpoints(ctx, after, auditLossCheckpointPage)
		if err != nil {
			return "", err
		}
		for _, cp := range page {
			if c.checkpointSignatureValid(cp) {
				if why := lower(cp); why != "" {
					return why, nil
				}
			}
		}
		if len(page) < auditLossCheckpointPage {
			return "", nil
		}
		after = page[len(page)-1].ID
	}
}

// auditRestartAcceptedIn reports whether accepted holds step 4's entry for rec.
func auditRestartAcceptedIn(accepted []AuditSealAccepted, rec *auditSeal) bool {
	d := rec.digest()
	return slices.ContainsFunc(accepted, func(a AuditSealAccepted) bool {
		return a.Kind == auditSealKindRestart && strings.Contains(a.Reason, "(record "+d+")")
	})
}

// auditRestartCompletingKey marks a context in which the unfinished restart
// is being judged or completed: its walk reads the chain as the restart left
// it, without the unfinished verdict (auditRestartUnfinishedProblem).
type auditRestartCompletingKey struct{}

func auditRestartCompleting(ctx context.Context) context.Context {
	return context.WithValue(ctx, auditRestartCompletingKey{}, true)
}

// auditRestartUnfinishedProblem is the walk's verdict on a restarted chain
// whose newest record is a restart with steps 2-4 not all done (ADR-134 §4.4
// S2): BROKEN, naming the --resume-seal digest, so no server certifies the
// chain before the command completes it.
func (c *KeyorixCore) auditRestartUnfinishedProblem(ctx context.Context, set *auditSealSet) (string, error) {
	n := len(set.recs)
	if n == 0 || !set.recs[n-1].isRestart() || ctx.Value(auditRestartCompletingKey{}) != nil {
		return "", nil
	}
	last := set.recs[n-1]
	missing, err := c.auditRestartStepsMissing(ctx, last)
	if err != nil || !missing {
		return "", err
	}
	done, err := c.auditRestartCompletedAt(ctx, last)
	if err != nil {
		return "", err
	}
	return auditRestartMissingProblem(last, done), nil
}

// auditRestartCompletedAt is the newest auditRestartCompletedEvent naming
// rec's digest, or 0. Completions are rare (one per restart or resume), so
// one page holds them.
func (c *KeyorixCore) auditRestartCompletedAt(ctx context.Context, rec *auditSeal) (uint, error) {
	action := auditRestartCompletedEvent
	evs, _, err := c.storage.GetAuditLogs(ctx, &storage.AuditFilter{Action: &action, PageSize: 1000, Count: storage.AuditCountNone})
	if err != nil {
		return 0, fmt.Errorf("failed to read the segment restart completion events: %w", err)
	}
	var id uint
	for _, e := range evs {
		if m := auditSealEventDigestRE.FindStringSubmatch(e.Description); m != nil && m[1] == rec.digest() {
			id = max(id, e.ID)
		}
	}
	return id, nil
}

// auditRestartMissingProblem is the verdict on a verification state that
// lacks restart rec's step-4 entry. done is rec's completion event (0 = none):
// with it the restart did complete and the state was put back or removed
// since; without it the command stopped before step 4. Either way the chain
// reads broken until --resume-seal saves the entry.
func auditRestartMissingProblem(rec *auditSeal, done uint) string {
	if done == 0 {
		return fmt.Sprintf("segment restart #%d is unfinished: run admin audit restart-chain --resume-seal %s", rec.Seq, rec.digest())
	}
	return fmt.Sprintf("segment restart #%d (record %s) completed at audit event #%d, but the persisted verification state does not carry it (an older row put back over the completed restart, or the row removed): find out who restored it, then run admin audit restart-chain --resume-seal %s to certify it again",
		rec.Seq, rec.digest(), done, rec.digest())
}

// bindAuditRestartDeployment binds this process's checkpoint signatures to
// the deployment the restart record names. Only a trail bound to a deployment
// can be restarted (the record and its genesis row carry the id), and the
// offline verifier then checks every newer checkpoint, high-water mark and
// witness under that id (internal/auditverify, deployment.go). The server does
// not load the id yet (DEPLOYBIND-2), so the command binds it here, after the
// audit_deployment_id row has been checked to name the same id; a process
// bound to another id is refused.
func (c *KeyorixCore) bindAuditRestartDeployment(ctx context.Context, rec *auditSeal) error {
	row, found, err := c.storage.GetSystemMetadata(ctx, auditDeploymentIDKey)
	if err != nil {
		return err
	}
	c.auditSealMu.Lock()
	defer c.auditSealMu.Unlock()
	switch {
	case !found || row != rec.DeploymentID:
		return auditRestartRefused("segment restart seal #%d names deployment %s, but the audit_deployment_id row names %s",
			rec.Seq, auditDeploymentFingerprint(rec.DeploymentID), fingerprintOrNone(row))
	case c.auditDeploymentID != "" && c.auditDeploymentID != rec.DeploymentID:
		return auditRestartRefused("segment restart seal #%d names deployment %s, but this server is bound to %s",
			rec.Seq, auditDeploymentFingerprint(rec.DeploymentID), auditDeploymentFingerprint(c.auditDeploymentID))
	}
	c.auditDeploymentID = rec.DeploymentID
	return nil
}

// ApplyAuditSegmentRestart writes the segment restart whose signed record is
// line (one audit_seals line: auditverify.SignSealLine of the planned v 3
// record), steps 1 to 4 of ADR-134 §4.4. It refuses, writing nothing, a line
// that is not a restart record following the stored seal list and
// authenticating under the current checkpoint key, a record whose closed tail
// is not the chain head, and an unfinished restart whose new segment walks
// cleanly (resume it instead).
func (c *KeyorixCore) ApplyAuditSegmentRestart(ctx context.Context, line string, write AuditSegmentRestartWriter) (*AuditSegmentRestartResult, error) {
	if write == nil {
		return nil, auditRestartRefused("no writer for the record and the genesis row")
	}
	if !c.AuditCheckpointsAvailable() {
		return nil, auditRestartRefused("the checkpoint signing key is not loaded")
	}
	res := &AuditSegmentRestartResult{}
	err := c.storage.WithAuditCheckpointLock(auditRestartCompleting(ctx), func(ctx context.Context) error {
		set, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if set.problem != "" {
			return auditRestartRefused("the audit seal record cannot be trusted: %s", set.problem)
		}
		old, found, err := c.storage.GetSystemMetadata(ctx, auditSealsKey)
		if err != nil {
			return err
		}
		val := line
		if found && old != "" {
			val = old + "\n" + line
		}
		recs, perr := parseAuditSeals(val)
		if perr != nil || len(recs) != len(set.recs)+1 {
			return auditRestartRefused("the restart record does not follow the stored seal list (%v): the seal list changed since the plan", perr)
		}
		rec := recs[len(recs)-1]
		if !rec.isRestart() {
			return auditRestartRefused("the record to write is not a segment restart record")
		}
		if rec.kid != c.auditCkptKeyVersion || !hmac.Equal([]byte(auditSealMAC(c.auditCkptKey, rec.kid, rec.payload)), []byte(rec.mac)) {
			return auditRestartRefused("the restart record is not signed under the current checkpoint key")
		}
		if err := c.bindAuditRestartDeployment(ctx, rec); err != nil {
			return err
		}
		pending, err := c.auditRestartPending(ctx, set)
		if err != nil {
			return err
		}
		if pending != nil && !pending.NewSegmentBroken {
			if pending.CompletedAt != 0 {
				return auditRestartRefused("segment restart seal #%d completed at audit event #%d, but the verification state no longer carries it, and its segment %d walks cleanly: certify it again with --resume-seal %s",
					pending.Seq, pending.CompletedAt, pending.Segment, pending.Digest)
			}
			return auditRestartRefused("segment restart seal #%d is unfinished and its segment %d walks cleanly: complete it with --resume-seal %s",
				pending.Seq, pending.Segment, pending.Digest)
		}
		head, err := c.storage.MaxAuditEventID(ctx)
		if err != nil {
			return err
		}
		if head != rec.Closed.Tail.ID {
			return auditRestartRefused("the chain head is audit event #%d, but the record closes the segment through #%d: the chain changed since the plan", head, rec.Closed.Tail.ID)
		}
		if err := c.sealHook("plan"); err != nil {
			return err
		}
		gid, err := write(ctx, AuditSegmentRestartWrite{OldSeals: old, OldFound: found, NewSeals: val, DeploymentID: rec.DeploymentID,
			Segment: rec.Segment, RecordDigest: rec.digest(), At: c.now()})
		if err != nil {
			return fmt.Errorf("write the restart record and the genesis row (one transaction: nothing was written): %w", err)
		}
		if err := c.sealHook("record"); err != nil {
			return &AuditSegmentRestartIncomplete{Seq: rec.Seq, Digest: rec.digest(), Err: err}
		}
		res.GenesisID = gid
		if err := c.completeAuditSegmentRestart(ctx, rec.digest(), false, res); err != nil {
			return &AuditSegmentRestartIncomplete{Seq: rec.Seq, Digest: rec.digest(), Err: err}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ResumeAuditSegmentRestart completes the unfinished segment restart whose
// record digest is digest: steps 2 to 4 over the current head, certifying the
// rows a server appended in between. It refuses a wrong digest, a restart that
// is not unfinished, and a new segment that does not walk cleanly.
func (c *KeyorixCore) ResumeAuditSegmentRestart(ctx context.Context, digest string) (*AuditSegmentRestartResult, error) {
	if !c.AuditCheckpointsAvailable() {
		return nil, auditRestartRefused("the checkpoint signing key is not loaded")
	}
	res := &AuditSegmentRestartResult{}
	err := c.storage.WithAuditCheckpointLock(auditRestartCompleting(ctx), func(ctx context.Context) error {
		set, err := c.loadAuditSeals(ctx)
		if err != nil {
			return err
		}
		if set.problem != "" {
			return auditRestartRefused("the audit seal record cannot be trusted (%s): a segment restart record that does not authenticate is not resumable, restore a backup", set.problem)
		}
		pending, err := c.auditRestartPending(ctx, set)
		if err != nil {
			return err
		}
		switch {
		case pending == nil && len(set.recs) > 0 && set.recs[len(set.recs)-1].isRestart():
			return auditRestartRefused("segment restart seal #%d is not unfinished: either it is complete, or the verification state is missing, unreadable or carries a discontinuity, "+
				"which is a sticky alarm a resume never accepts quietly; read admin audit verify, and record a discontinuity with a new segment restart record and its reason (ADR-134 D2)", set.recs[len(set.recs)-1].Seq)
		case pending == nil:
			return auditRestartRefused("no segment restart is unfinished: nothing to resume")
		case pending.Digest != digest:
			return auditRestartRefused("the unfinished segment restart is seal #%d with record digest %s, not %s", pending.Seq, pending.Digest, digest)
		case pending.NewSegmentBroken:
			return auditRestartRefused("segment %d is broken (%s): it cannot be certified; run admin audit restart-chain to close it with a new record", pending.Segment, pending.Reason)
		}
		anchor, err := c.loadAuditRetentionAnchor(ctx)
		if err != nil {
			return err
		}
		v, err := c.walkAuditChainRacingPurge(ctx, storage.AuditChainSegment{Anchor: anchor})
		if err != nil {
			return err
		}
		if v.Reanchored != nil {
			anchor = v.Reanchored
		}
		if why, err := c.auditRestartResumeLowerProblem(ctx, v, anchor); err != nil {
			return err
		} else if why != "" {
			return auditRestartRefused("%s; a resume never certifies fewer rows: record the loss with a new record (admin audit restart-chain) instead", why)
		}
		if err := c.completeAuditSegmentRestart(ctx, digest, true, res); err != nil {
			return &AuditSegmentRestartIncomplete{Seq: pending.Seq, Digest: digest, Err: err}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// completeAuditSegmentRestart is steps 2 to 4 for the newest record (digest),
// under the checkpoint lock. Its callers report a failure as
// AuditSegmentRestartIncomplete: the record stands, the restart is unfinished.
func (c *KeyorixCore) completeAuditSegmentRestart(ctx context.Context, digest string, resume bool, res *AuditSegmentRestartResult) error {
	set, err := c.loadAuditSeals(ctx)
	if err != nil {
		return err
	}
	if set.problem != "" || len(set.recs) == 0 {
		return fmt.Errorf("the seal record does not verify after writing it: %s", set.problem)
	}
	last := set.recs[len(set.recs)-1]
	if !last.isRestart() || last.digest() != digest {
		return fmt.Errorf("the newest seal record is not the segment restart %s", digest)
	}
	if err := c.bindAuditRestartDeployment(ctx, last); err != nil {
		return err
	}
	res.Seq, res.Digest, res.Segment = last.Seq, digest, last.Segment
	res.ClosedFrom, res.ClosedTail = last.Closed.From.ID, last.Closed.Tail.ID
	for _, b := range last.Closed.Breaks {
		if b.ID != 0 {
			res.FirstBreak = b.ID
			break
		}
	}
	// A segment restart plans no surviving head: its record names a new
	// segment whose genesis row is written with it, so the pin is empty.
	cp, hw, err := c.resealAuditCheckpoint(ctx, resume, AuditSealCount{})
	if err != nil {
		return fmt.Errorf("step 2, the checkpoint, high-water mark and witness: %w", err)
	}
	res.Checkpoint, res.HighWater = cp, hw
	if err := c.sealHook("high-water"); err != nil {
		return err
	}
	res.AnchorPath, res.AnchorProblem = c.publishSealedAuditAnchor(ctx, cp)
	if err := c.sealHook("publish"); err != nil {
		return err
	}
	st, _, err := c.loadAuditVerifyStateUnobserved(ctx)
	if err != nil {
		return err
	}
	accepted := auditLossResumeAccepted(&auditSeal{}, st)
	accepted = append([]AuditSealAccepted{{What: "walk", Kind: auditSealKindRestart, Reason: auditRestartAcceptedReason(last, res.FirstBreak)}}, accepted...)
	if err := c.sealHook("verify-state"); err != nil {
		return err
	}
	if err := c.saveRestartAuditVerifyState(ctx, last, st, accepted, cp); err != nil {
		return fmt.Errorf("step 4, the verification state: %w", err)
	}
	// The restart is complete; the record of it is appended after, so it
	// never claims a completion step 4 did not save.
	if !c.writeAuditEventFull(ctx, auditRestartCompletedEvent, nil, nil, nil, "", auditRestartCompletedText(last, cp, resume)) {
		res.CompletionProblem = "the in-chain " + auditRestartCompletedEvent + " event could not be appended"
		return nil
	}
	// The command runs under the exclusive database lock: the head is the
	// event just appended.
	if head, err := c.storage.MaxAuditEventID(ctx); err == nil && head > cp.HeadID {
		res.CompletionID = head
	}
	return nil
}

// saveRestartAuditVerifyState is step 4: saveSealedAuditVerifyState's state,
// judged done by rec's accepted entry rather than by the seal count (a server
// may have saved a state under every seal in between, see
// auditRestartStepsMissing).
func (c *KeyorixCore) saveRestartAuditVerifyState(ctx context.Context, rec *auditSeal, prev *auditVerifyState, accepted []AuditSealAccepted, cp *models.AuditCheckpoint) error {
	if auditRestartAcceptedIn(prev.Accepted, rec) && prev.Discontinuity == nil {
		return nil // saved by an earlier run
	}
	st := &auditVerifyState{V: 1, KeyEpoch: prev.KeyEpoch, Accepted: append(slices.Clone(prev.Accepted), accepted...), stored: prev.stored}
	st.Gen = max(prev.Gen, c.auditVerifyGenSeen.Load(), c.auditVerifyFailureGenFloor()) + 1
	st.LastCheck = &auditTailCheck{At: c.now(), Valid: true, CheckpointID: cp.ID, ThroughID: cp.HeadID, HeadHash: cp.HeadHash,
		CertifiedEvents: cp.ChainedEvents, ChainedEvents: cp.ChainedEvents, Checkpointed: true}
	st.Pin = &auditVerifyPin{Events: cp.ChainedEvents, HeadID: cp.HeadID, HeadHash: cp.HeadHash}
	return c.saveAuditVerifyState(ctx, st)
}

// auditRestartAcceptedReason is the accepted-list entry of restart rec.
func auditRestartAcceptedReason(rec *auditSeal, first uint) string {
	cl := rec.Closed
	why := fmt.Sprintf("segment %d (audit events #%d through #%d) was closed by segment restart seal #%d (record %s) with %d break(s)",
		rec.Segment-1, cl.From.ID, cl.Tail.ID, rec.Seq, rec.digest(), cl.BreakCount)
	if first != 0 {
		why += fmt.Sprintf(", first at #%d", first)
	}
	return why + "; it stays broken as recorded"
}
