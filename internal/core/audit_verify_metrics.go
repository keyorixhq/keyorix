// audit_verify_metrics.go — Prometheus view of audit-chain verification.
//
// These register on internal/protectedmetrics, NOT the default registry: when a
// verification last passed and whether a break has been recorded tell an attacker
// when tampering is least likely to be noticed and whether it was noticed. They are
// served only at the authenticated GET /api/v1/admin/scheduler-metrics.
//
// They mirror the signed persisted verification state (audit_verify_state.go), set
// whenever that state is saved or loaded and trusted. Only the replica that runs the
// checkpoint scheduler saves, so alerts should aggregate across replicas with max()
// and treat a series missing on every replica as "never verified".
package core

import (
	"context"
	"math"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/keyorixhq/keyorix/internal/protectedmetrics"
)

const (
	auditVerifyCheckTail = "tail"
	auditVerifyCheckFull = "full"
)

var (
	auditVerifyLastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "keyorix_audit_verify_last_success_timestamp_seconds",
		Help: "Unix time of the last audit-chain verification that passed, by check (tail = latest-checkpoint tail check; full = complete rolling or background re-walk). Absent until one has passed.",
	}, []string{"check"})

	auditVerifyFailureRecorded = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "keyorix_audit_verify_failure_recorded",
		Help: "1 while a sticky audit-chain verification failure (a detected break) is recorded; it clears only after a passing full verification. NaN until this process has read the state. Page on 1.",
	})

	auditVerifyStateRejected = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "keyorix_audit_verify_state_rejected",
		Help: "1 while the persisted verification state was found untrusted (bad signature, replayed or rolled back) and the status is therefore not_proven; it clears after a passing full verification. NaN until this process has read the state.",
	})

	// Counts only the refusal by the signed verification state (auditVerifyStateTruncation).
	// A checkpoint refused for sitting below the high-water mark, or for a failing
	// checkpoint or mark signature, is a refusal too but is not counted here; those
	// leave the sticky failure (keyorix_audit_verify_failure_recorded) or the
	// checkpoint error log.
	auditCheckpointTruncationRefused = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_verify_state_truncation_refused_total",
		Help: "Checkpoint writes refused because the signed audit verification state, still authentic under the current key, proves the chain was truncated (a relabelled key_version cannot re-baseline it). Does not count refusals for a chain below the high-water mark. Page on any increase.",
	})

	// Deprecated: the former name of auditCheckpointTruncationRefused, which claimed
	// every truncation refusal. Incremented together with it for one release so that
	// an existing dashboard or alert keeps working; remove it in the release after.
	auditCheckpointTruncationRefusedLegacy = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_checkpoint_truncation_refused_total",
		Help: "Deprecated alias of keyorix_audit_verify_state_truncation_refused_total, removed in the next release. Despite the name it counts only refusals by the signed audit verification state, not every truncation refusal.",
	})

	auditVerifyStateDiscontinuityRecorded = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "keyorix_audit_verify_state_discontinuity",
		Help: "1 while a sticky audit verification state discontinuity is recorded: the persisted state was deleted, garbled, signed under another key epoch, claimed rows past the chain head or predated a recorded break, so continuity with earlier verifications is lost. No verification clears it; keyorix_audit_verify_failure_recorded is 1 too. NaN until this process has read the state. Page on 1.",
	})

	auditVerifySealRecords = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "keyorix_audit_verify_seal_records",
		Help: "Authenticated audit seal records, by kind: loss (an accepted loss, admin audit accept-loss; the chain reads sealed) and repair (a row modified after it was written and restored to its certified original; the chain reads repaired), and restart (a segment restart, ADR-134; the chain reads restarted). Any non-zero value means the chain is never reported valid. Absent until this process has authenticated the seal record.",
	}, []string{"kind"})

	auditVerifyStateDiscontinuities = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "keyorix_audit_verify_state_discontinuities_total",
		Help: "Audit verification state discontinuities this process detected and recorded (each also appends a system.audit_verification_state_discontinuity event). Page on any increase.",
	})
)

func init() {
	protectedmetrics.MustRegister(auditVerifyLastSuccess, auditVerifyFailureRecorded, auditVerifyStateRejected, auditCheckpointTruncationRefused,
		auditCheckpointTruncationRefusedLegacy, auditVerifyStateDiscontinuityRecorded, auditVerifyStateDiscontinuities, auditVerifySealRecords)
	// Unknown until this process has read the persisted state, never a false 0: a
	// restarted server must not report "no break recorded" before it has looked.
	auditVerifyFailureRecorded.Set(math.NaN())
	auditVerifyStateRejected.Set(math.NaN())
	auditVerifyStateDiscontinuityRecorded.Set(math.NaN())
}

// PublishAuditVerifyState reads the persisted verification state once and publishes
// it to the audit-verify gauges. The server calls it at startup on every replica:
// otherwise a restart shows no recorded failure until the first checkpoint tick
// (deferred by up to one interval, AuditCheckpointFirstTickDelay), which resolves a
// KeyorixAuditChainBreakRecorded page while the sticky failure is still recorded.
func (c *KeyorixCore) PublishAuditVerifyState(ctx context.Context) error {
	_, _, err := c.loadAuditVerifyState(ctx)
	return err
}

// countAuditStateTruncationRefused counts a refusal by the signed verification state
// on the current counter and on its deprecated alias.
func countAuditStateTruncationRefused() {
	auditCheckpointTruncationRefused.Inc()
	auditCheckpointTruncationRefusedLegacy.Inc()
}

func boolGauge(g prometheus.Gauge, v bool) {
	if v {
		g.Set(1)
		return
	}
	g.Set(0)
}

// observeAuditVerifyState publishes a trusted state's facts, but only if st is the
// newest generation published so far. A status reader that loaded generation N
// without the lock can reach this after a concurrent save of N+1 recorded a failure;
// publishing N then would lower the failure gauge and mask a tamper page. The check
// and the writes share one lock, so two publishers cannot interleave.
func (c *KeyorixCore) observeAuditVerifyState(st *auditVerifyState) {
	if st == nil {
		return
	}
	c.auditVerifyPubMu.Lock()
	defer c.auditVerifyPubMu.Unlock()
	if st.Gen < c.auditVerifyGenPublished {
		return
	}
	c.auditVerifyGenPublished = st.Gen
	if st.LastCheck != nil && st.LastCheck.Valid {
		auditVerifyLastSuccess.WithLabelValues(auditVerifyCheckTail).Set(float64(st.LastCheck.At.Unix()))
	}
	if st.LastFull != nil && st.LastFull.Valid {
		auditVerifyLastSuccess.WithLabelValues(auditVerifyCheckFull).Set(float64(st.LastFull.CompletedAt.Unix()))
	}
	boolGauge(auditVerifyFailureRecorded, st.Failure != nil || st.Discontinuity != nil)
	boolGauge(auditVerifyStateRejected, st.Rejected != nil)
	boolGauge(auditVerifyStateDiscontinuityRecorded, st.Discontinuity != nil)
}

// observeAuditVerifyStateUntrusted marks a load that found the persisted row
// untrusted (rejected) or not continuable (a discontinuity). It only raises the
// flags: the rejected flag for a rejection, the failure and discontinuity flags
// when the returned state carries a sticky failure or discontinuity, which
// loadAuditVerifyStateUnobserved keeps. A later trusted save/load of a newer
// generation lowers them (a discontinuity is carried into every later save).
//
// Raising takes the same lock as observeAuditVerifyState and moves the published
// generation past everything this process has seen (st.Gen, and the generation
// floor, since a malformed or rolled-back row reports a low or zero Gen). Otherwise
// a status reader that loaded generation N before this load could still publish N
// afterwards, lower the flags again and mask the tamper page.
func (c *KeyorixCore) observeAuditVerifyStateUntrusted(st *auditVerifyState, rejected bool) {
	c.auditVerifyPubMu.Lock()
	defer c.auditVerifyPubMu.Unlock()
	next := c.auditVerifyGenSeen.Load() + 1
	if st != nil {
		next = max(next, st.Gen+1)
	}
	c.auditVerifyGenPublished = max(c.auditVerifyGenPublished, next)
	if rejected {
		auditVerifyStateRejected.Set(1)
	}
	if st != nil && (st.Failure != nil || st.Discontinuity != nil) {
		auditVerifyFailureRecorded.Set(1)
	}
	if st != nil && st.Discontinuity != nil {
		auditVerifyStateDiscontinuityRecorded.Set(1)
	}
}

// observeAuditSealRecords publishes the number of authenticated seal records by
// kind (audit_seal.go, audit_seal_repair.go).
func observeAuditSealRecords(recs []*auditSeal) {
	var loss, repair, restart int
	for _, r := range recs {
		switch {
		case r.isRepair():
			repair++
		case r.isRestart():
			restart++
		default:
			loss++
		}
	}
	auditVerifySealRecords.WithLabelValues("loss").Set(float64(loss))
	auditVerifySealRecords.WithLabelValues("repair").Set(float64(repair))
	auditVerifySealRecords.WithLabelValues("restart").Set(float64(restart))
}
