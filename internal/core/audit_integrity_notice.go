// audit_integrity_notice.go is the D7 notice of ADR-134 §6.4: once a segment
// restart has switched the tamper alarm off, every response that returns audit
// events carries one notice naming the ranges of closed, broken segments, so
// that a reader of those rows is still told. There is no per-row flag.
//
// The ranges come from the authenticated segment restart records of the seal
// row (version 3, kind restart), read here on their own: the server's own walk
// does not certify past a restart yet (ADR-134 FORMAT-2), and a notice must not
// wait for it. A record that does not authenticate is never read for ranges; the
// notice then says the segments cannot be named.
package core

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// auditSealVersionRestart and auditSealKindRestart identify a segment restart
// record in the seal row (internal/auditverify: SealKindRestart).
const (
	auditSealVersionRestart = 3
	auditSealKindRestart    = "restart"
	// auditBreakStateDiscontinuity names a state, not a row; it has no id.
	auditBreakStateDiscontinuity = "state_discontinuity"
)

// AuditClosedSegment is one closed, broken segment of a restarted chain.
type AuditClosedSegment struct {
	// Segment is the closed segment's number (1 is the first).
	Segment int `json:"segment"`
	// RestartSeq and RestartAt are the restart record that closed it.
	RestartSeq int       `json:"restart_seq"`
	RestartAt  time.Time `json:"restart_at"`
	FromID     uint64    `json:"from_id"`
	ThroughID  uint64    `json:"through_id"`
	// FirstBrokenID is the first row the record lists as broken (0: only a
	// verification state discontinuity is recorded).
	FirstBrokenID uint64 `json:"first_broken_id,omitempty"`
	BreakCount    int64  `json:"break_count"`
}

// AuditIntegrityNotice is the one notice of a response that returns audit
// events. Message is the text every surface shows; Segments are the ranges.
type AuditIntegrityNotice struct {
	Message  string               `json:"message"`
	Segments []AuditClosedSegment `json:"segments"`
	// Unauthenticated: a restart record failed its signature (or the checkpoint
	// key is not available), so no range is named.
	Unauthenticated bool `json:"unauthenticated,omitempty"`
}

// restartNoticeBreak and restartNoticeRecord are the fields of a restart
// record the notice reads (the rest is the verifier's).
type restartNoticeBreak struct {
	ID   uint64 `json:"id"`
	Kind string `json:"kind"`
}

type restartNoticeCommitment struct {
	Breaks     []restartNoticeBreak `json:"breaks"`
	BreakCount int64                `json:"break_count"`
}

type restartNoticeRecord struct {
	V       int       `json:"v"`
	Seq     int       `json:"seq"`
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Segment int       `json:"segment"`
	Closed  *struct {
		From struct {
			ID uint64 `json:"id"`
		} `json:"from"`
		Tail struct {
			ID uint64 `json:"id"`
		} `json:"tail"`
		restartNoticeCommitment
	} `json:"closed"`
	Reclosed []struct {
		Segment int `json:"segment"`
		restartNoticeCommitment
	} `json:"reclosed"`

	payload  []byte
	kid, mac string
}

const (
	auditUnauthenticatedNotice = "The audit chain was restarted after a break, but the segment restart records cannot be authenticated, so the closed segments cannot be named. Do not treat any audit event as verified."
	auditNoticeLead            = "The audit chain was restarted after a break. "
	auditNoticeTail            = "Do not treat the events of a closed segment as verified."
)

// firstRowBreak is the id of the first listed break that names a row.
func (c restartNoticeCommitment) firstRowBreak() uint64 {
	for _, b := range c.Breaks {
		if b.Kind != auditBreakStateDiscontinuity && b.ID != 0 {
			return b.ID
		}
	}
	return 0
}

// parseRestartNoticeRecords returns the restart records of the stored seal row
// in stored order. A line another reader would refuse is skipped: the chain's
// own verdict reports a malformed row; here only restart records matter.
func parseRestartNoticeRecords(val string) []*restartNoticeRecord {
	var out []*restartNoticeRecord
	for line := range strings.SplitSeq(val, "\n") {
		parts := strings.Split(line, auditVerifyStateSep)
		if len(parts) != 4 || parts[0] != "aseal-v1" {
			continue
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		r := &restartNoticeRecord{}
		if json.Unmarshal(payload, r) != nil || r.V != auditSealVersionRestart || r.Kind != auditSealKindRestart {
			continue
		}
		r.payload, r.kid, r.mac = payload, parts[2], parts[3]
		out = append(out, r)
	}
	return out
}

// AuditIntegrityNotice returns the notice for a response that returns audit
// events, or nil when the chain was never restarted. A closed segment that
// retention purged whole is no longer named. A restart record that does not
// authenticate gives a notice that names nothing and says so, never nil.
func (c *KeyorixCore) AuditIntegrityNotice(ctx context.Context) (*AuditIntegrityNotice, error) {
	val, ok, err := c.storage.GetSystemMetadata(ctx, auditSealsKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read the audit seal records: %w", err)
	}
	if !ok {
		return nil, nil
	}
	recs := parseRestartNoticeRecords(val)
	if len(recs) == 0 {
		return nil, nil
	}
	unauthenticated := &AuditIntegrityNotice{Message: auditUnauthenticatedNotice, Segments: []AuditClosedSegment{}, Unauthenticated: true}
	if !c.AuditCheckpointsAvailable() {
		return unauthenticated, nil
	}
	carried, err := c.auditSealsCarried(ctx, val)
	if err != nil {
		return nil, err
	}
	if !carried {
		for _, r := range recs {
			if !hmac.Equal([]byte(auditSealMAC(c.auditCkptKey, c.auditCkptKeyVersion, r.payload)), []byte(r.mac)) {
				return unauthenticated, nil
			}
		}
	}
	anchor, err := c.loadAuditRetentionAnchor(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load audit chain re-anchor: %w", err)
	}

	bySegment := map[int]*AuditClosedSegment{}
	var order []int
	for _, r := range recs {
		if r.Closed == nil || r.Segment < 2 {
			return unauthenticated, nil // signed but not a restart record this reader knows
		}
		seg := &AuditClosedSegment{
			Segment: r.Segment - 1, RestartSeq: r.Seq, RestartAt: r.At,
			FromID: r.Closed.From.ID, ThroughID: r.Closed.Tail.ID,
			FirstBrokenID: r.Closed.firstRowBreak(), BreakCount: r.Closed.BreakCount,
		}
		bySegment[seg.Segment] = seg
		order = append(order, seg.Segment)
		// A reclose (ADR-134 F9) replaces an earlier segment's break list.
		for _, rc := range r.Reclosed {
			if s := bySegment[rc.Segment]; s != nil {
				s.FirstBrokenID, s.BreakCount = rc.firstRowBreak(), rc.BreakCount
			}
		}
	}

	notice := &AuditIntegrityNotice{Segments: []AuditClosedSegment{}}
	var b strings.Builder
	for _, n := range order {
		s := bySegment[n]
		if s.BreakCount == 0 || (anchor != nil && uint64(anchor.RowID) > s.ThroughID) {
			continue
		}
		notice.Segments = append(notice.Segments, *s)
		b.WriteString(s.sentence())
		b.WriteByte(' ')
	}
	if len(notice.Segments) == 0 {
		return nil, nil
	}
	notice.Message = auditNoticeLead + b.String() + auditNoticeTail
	return notice, nil
}

// sentence is the notice's line for one closed segment, as ADR-134 §6.4 words
// it: the id range, where it is broken, and which restart closed it.
func (s *AuditClosedSegment) sentence() string {
	broken := "BROKEN"
	if s.FirstBrokenID != 0 {
		broken = fmt.Sprintf("BROKEN at #%d", s.FirstBrokenID)
	}
	return fmt.Sprintf("Events #%d–#%d belong to closed segment %d, %s (segment restart #%d, %s).",
		s.FromID, s.ThroughID, s.Segment, broken, s.RestartSeq, s.RestartAt.UTC().Format("2006-01-02"))
}
