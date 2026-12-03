package core

import (
	"context"
	"time"

	"github.com/keyorixhq/keyorix/internal/besteffort"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Audit event types the server records about its own TLS certificate (ADR-126
// section 2.13). Actor kind system: no person acts.
const (
	// EventTLSCertReloaded: a changed byo pair passed every check and is now served.
	EventTLSCertReloaded = "tls.cert_reloaded"
	// EventTLSReloadRejected: a changed byo pair was refused; the previous pair
	// is still served.
	EventTLSReloadRejected = "tls.reload_rejected"
)

// AuditTLSCertReloaded records that listener now serves the certificate with
// this fingerprint. The description carries no key material.
func (c *KeyorixCore) AuditTLSCertReloaded(ctx context.Context, listener, fingerprint string, notAfter time.Time) {
	defer besteffort.RunRecover("audit.AuditTLSCertReloaded")()
	ok := true
	c.emitAudit(ctx, &models.AuditEvent{
		EventType: EventTLSCertReloaded,
		Description: "TLS certificate reloaded on the " + listener + " listener: fingerprint " + fingerprint +
			", expires " + notAfter.UTC().Format(time.RFC3339),
		Success:   &ok,
		ActorType: "system",
		EventTime: time.Now(),
	})
}

// AuditTLSReloadRejected records that a changed certificate pair was refused on
// listener for reason (a servercert.Reason) and why, in plain words.
func (c *KeyorixCore) AuditTLSReloadRejected(ctx context.Context, listener, reason, detail string) {
	defer besteffort.RunRecover("audit.AuditTLSReloadRejected")()
	ok := false
	c.emitAudit(ctx, &models.AuditEvent{
		EventType: EventTLSReloadRejected,
		Description: "TLS certificate change refused on the " + listener + " listener (" + reason + "): " + detail +
			"; the previous certificate is still served",
		Success:   &ok,
		ActorType: "system",
		EventTime: time.Now(),
	})
}
