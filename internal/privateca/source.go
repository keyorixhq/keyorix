package privateca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/localca"
)

// RenewCheckInterval is how often the source checks whether its leaf is due
// (ADR-126 2.3: an hourly ticker). A renew_before shorter than four intervals
// (a test setting such as 2m) gets a quarter of it instead: CheckInterval.
const RenewCheckInterval = time.Hour

// minCheckInterval bounds CheckInterval from below.
const minCheckInterval = time.Second

// caExpiryWarnEvery rate-limits the "rotate the CA" line once leaves can no
// longer be extended (the issuer is inside the renewal margin).
const caExpiryWarnEvery = 24 * time.Hour

// LeafIssued is the content of a tls.leaf_issued audit record (ADR-126 2.13).
// It carries no key material.
type LeafIssued struct {
	Serial      string
	Fingerprint string
	SANs        []string
	NotAfter    time.Time
	Replica     string
}

// LeafAuditor records leaf issuance. AuditTLSLeafIssued must return an error
// when the record was not committed: the new leaf is then never served
// (answer audit-before-leaf a).
type LeafAuditor interface {
	AuditTLSLeafIssued(ctx context.Context, e LeafIssued) error
	AuditTLSLeafRenewalFailed(ctx context.Context, step, errClass string)
}

// Source is the private-ca certificate source of both listeners: one leaf per
// process, held in memory only, renewed in place without a restart. It never
// sets CurvePreferences (it is not a tls.Config), keeping
// INV-GRPC-pq-key-exchange.
type Source struct {
	issuer      *localca.Issuer
	audit       LeafAuditor
	leafLife    time.Duration
	renewBefore time.Duration
	buildDate   string
	replica     string
	now         func() time.Time
	logf        func(string, ...any)

	issuerNotAfter time.Time
	lastCAWarn     time.Time
	caEnd          time.Time // CAEnd of the issuer and its root
	lastNotice     time.Time

	mu      sync.Mutex // serialises renewals; GetCertificate never takes it
	current atomic.Pointer[tls.Certificate]
	expires atomic.Int64 // current leaf's NotAfter, unix seconds
}

// SourceParams configures NewSource.
type SourceParams struct {
	Issuer      *localca.Issuer
	Audit       LeafAuditor
	LeafLife    time.Duration
	RenewBefore time.Duration
	BuildDate   string
	Replica     string
	Now         func() time.Time     // nil = time.Now
	Logf        func(string, ...any) // nil = log.Printf
}

// NewSource issues the first leaf and returns the source serving it. There is
// no older leaf to fall back on, so any failure (sign, verify, audit) is
// returned and the server refuses to start (ADR-126 2.14).
func NewSource(ctx context.Context, p SourceParams) (*Source, error) {
	if p.Issuer == nil || p.Audit == nil {
		return nil, errors.New("private CA source: issuer and auditor are required")
	}
	s := &Source{
		issuer: p.Issuer, audit: p.Audit, leafLife: p.LeafLife, renewBefore: p.RenewBefore,
		buildDate: p.BuildDate, replica: p.Replica, now: p.Now, logf: p.Logf,
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.logf == nil {
		s.logf = log.Printf
	}
	ic, err := x509.ParseCertificate(p.Issuer.CertDER())
	if err != nil {
		return nil, fmt.Errorf("private CA source: issuer certificate: %w", err)
	}
	s.issuerNotAfter = ic.NotAfter
	if s.caEnd, err = CAEnd(p.Issuer.RootDER(), p.Issuer.CertDER()); err != nil {
		return nil, fmt.Errorf("private CA source: %w", err)
	}
	if err := s.renew(ctx); err != nil {
		return nil, err
	}
	s.noticeExpiry()
	return s, nil
}

// noticeExpiry logs the CA expiry notice (ExpiryNotice) at most once per
// expiryNoticeEvery, from ExpiryNoticeWithin before the CA's end.
func (s *Source) noticeExpiry() {
	now := s.now()
	msg := ExpiryNotice(s.caEnd, now)
	if msg == "" || (!s.lastNotice.IsZero() && now.Sub(s.lastNotice) < expiryNoticeEvery) {
		return
	}
	s.lastNotice = now
	s.logf("WARNING: %s", msg)
}

// GetCertificate serves the current leaf. It is lock-free: a renewal swaps the
// pointer only after the new leaf verified and its audit record committed.
func (s *Source) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := s.current.Load()
	if c == nil {
		return nil, errors.New("private CA: no server certificate is available")
	}
	return c, nil
}

// NotAfter is the current leaf's expiry.
func (s *Source) NotAfter() time.Time { return time.Unix(s.expires.Load(), 0).UTC() }

// CheckInterval is how often Run checks: RenewCheckInterval, or a quarter of
// renew_before when that is shorter, so a leaf is never missed between ticks.
func (s *Source) CheckInterval() time.Duration {
	d := RenewCheckInterval
	if q := s.renewBefore / 4; q < d {
		d = q
	}
	return max(d, minCheckInterval)
}

// Due reports whether the current leaf is inside its renewal margin.
func (s *Source) Due() bool {
	return !s.now().Before(s.NotAfter().Add(-s.renewBefore))
}

// Run checks every interval until ctx ends and renews a leaf that is due. A
// failed renewal keeps the current leaf, is logged and audited, and is retried
// on the next tick: the 30-day margin turns an audit outage into a delayed
// renewal, not a TLS outage.
func (s *Source) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = s.RenewIfDue(ctx)
		}
	}
}

// RenewIfDue renews the leaf when it is due and reports the failure, if any.
// Every call (every tick) also gives the CA expiry notice its chance.
func (s *Source) RenewIfDue(ctx context.Context) error {
	s.noticeExpiry()
	if !s.Due() {
		return nil
	}
	if !s.NotAfter().Before(s.issuerNotAfter.Truncate(time.Second)) {
		// The leaf already ends with the issuer: a new one would not last longer,
		// so none is issued (and audited) every tick. The CA must be rotated.
		if now := s.now(); now.Sub(s.lastCAWarn) >= caExpiryWarnEvery {
			s.lastCAWarn = now
			s.logf("WARNING: private CA: the CA expires %s and the server certificate cannot outlive it: a new CA is needed before then (`keyorix-server admin tls rotate-ca`); after it expires clients refuse the server",
				s.issuerNotAfter.UTC().Format(time.RFC3339))
		}
		return nil
	}
	err := s.renew(ctx)
	if err != nil {
		s.logf("private CA: server certificate renewal failed, still serving the current one (expires %s), retrying in %s: %v",
			s.NotAfter().Format(time.RFC3339), s.CheckInterval(), err)
	}
	return err
}

// stepError names the renewal step that failed, for tls.leaf_renewal_failed.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return e.step + ": " + e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

// renew issues (sign + verify, inside localca), audits, then swaps. The order is
// the point: nothing is served that the audit trail does not already hold.
func (s *Source) renew(ctx context.Context) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A panic in a step (the audit write gates serving and does not recover its
	// own) is a failed renewal: the current leaf stays and the server keeps
	// running. Nothing was swapped, the swap is the last statement.
	defer func() {
		if r := recover(); r != nil {
			err = &stepError{step: "panic", err: fmt.Errorf("%v", besteffort.OneLine(r))}
		}
	}()
	leaf, err := s.issuer.IssueLeaf(localca.LeafParams{Lifetime: s.leafLife, Clock: s.now, BuildDate: s.buildDate})
	if err != nil {
		return s.failed("issue", err)
	}
	ev := LeafIssued{Serial: leaf.Serial, Fingerprint: leaf.Fingerprint, SANs: leaf.SANs, NotAfter: leaf.NotAfter, Replica: s.replica}
	if err := s.audit.AuditTLSLeafIssued(ctx, ev); err != nil {
		return s.failed("audit", fmt.Errorf("the tls.leaf_issued audit record could not be written, so the new server certificate is not served: %w", err))
	}
	cert := leaf.TLSCertificate()
	s.current.Store(&cert)
	s.expires.Store(leaf.NotAfter.Unix())
	s.logf("private CA: serving server certificate serial %s for %v, expires %s", leaf.Serial, leaf.SANs, leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func (s *Source) failed(step string, err error) error {
	class := "error"
	if p, ok := localca.ProblemOf(err); ok {
		class = string(p)
	}
	// Best effort, also for step "audit": the outage may have been transient.
	s.audit.AuditTLSLeafRenewalFailed(context.Background(), step, class)
	return &stepError{step: step, err: err}
}
