package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Audit event types of the private CA (ADR-126 sections 2.3 and 2.13). Actor
// kind system. Descriptions carry fingerprints, serials and names, never key
// material.
const (
	// EventTLSCACreated: the server created its private CA on first start.
	EventTLSCACreated = "tls.ca_created"
	// EventTLSLeafIssued: a server certificate was issued; committed BEFORE the
	// certificate is served.
	EventTLSLeafIssued = "tls.leaf_issued"
	// EventTLSLeafRenewalFailed: a renewal step failed; the current certificate
	// is still served.
	EventTLSLeafRenewalFailed = "tls.leaf_renewal_failed"
)

// AuditTLSCACreated records the private CA's creation. It returns an error when
// the record was not committed: the CA is then not used (fail closed).
// server/boot_private_ca.go adapts these to privateca.Auditor (core does not
// import the encryption-dependent wiring package, ADR-109).
func (c *KeyorixCore) AuditTLSCACreated(ctx context.Context, rootFP, issuerFP string, names []string, caLife, leafLife time.Duration, rootKeyMode string) error {
	ok := true
	if !c.emitAudit(ctx, &models.AuditEvent{
		EventType: EventTLSCACreated,
		Description: fmt.Sprintf("private CA created for names %s: root %s, issuer %s, CA lifetime %s, leaf lifetime %s, root_key %s",
			strings.Join(names, ", "), rootFP, issuerFP, caLife, leafLife, rootKeyMode),
		Success:   &ok,
		ActorType: "system",
		EventTime: time.Now(),
	}) {
		return fmt.Errorf("%w: audit event %q was not recorded", ErrMutationAuditUnavailable, EventTLSCACreated)
	}
	return nil
}

// AuditTLSLeafIssued records a server certificate before it is served. An
// error means it was not committed and the certificate must not be served
// (answer audit-before-leaf a).
func (c *KeyorixCore) AuditTLSLeafIssued(ctx context.Context, serial, fingerprint string, sans []string, notAfter time.Time, replica string) error {
	ok := true
	if !c.emitAudit(ctx, &models.AuditEvent{
		EventType: EventTLSLeafIssued,
		Description: fmt.Sprintf("server certificate issued by the private CA: serial %s, fingerprint %s, names %s, expires %s, replica %s",
			serial, fingerprint, strings.Join(sans, ", "), notAfter.UTC().Format(time.RFC3339), replica),
		Success:   &ok,
		ActorType: "system",
		EventTime: time.Now(),
	}) {
		return fmt.Errorf("%w: audit event %q was not recorded", ErrMutationAuditUnavailable, EventTLSLeafIssued)
	}
	return nil
}

// AuditTLSLeafRenewalFailed records a failed renewal step (best effort).
func (c *KeyorixCore) AuditTLSLeafRenewalFailed(ctx context.Context, step, errClass string) {
	defer besteffort.RunRecover("audit.AuditTLSLeafRenewalFailed")()
	ok := false
	c.emitAudit(ctx, &models.AuditEvent{
		EventType:   EventTLSLeafRenewalFailed,
		Description: "server certificate renewal failed at step " + step + " (" + errClass + "); the current certificate is still served",
		Success:     &ok,
		ActorType:   "system",
		EventTime:   time.Now(),
	})
}
