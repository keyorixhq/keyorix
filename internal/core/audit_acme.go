package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// EventTLSACMECertificateObtained: the server obtained a certificate from its
// ACME CA (ADR-126 2.13, source acme). Committed before the certificate is
// stored in the shared cache and before it is served. Actor kind system.
const EventTLSACMECertificateObtained = "tls.acme_certificate_obtained"

// AuditTLSACMECertificateObtained records an obtained ACME certificate:
// domain, notAfter and the directory host (never the directory URL, which
// may carry a token, and never key material). It returns an error when the
// record was not committed: the certificate is then neither stored nor served
// (fail closed). server/boot_acme.go adapts it to acmecert.Auditor.
//
// A panic while recording is recovered into an error, never into nil: the
// callers run on a TLS handshake and on autocert's renewal goroutine (which
// has no recover), and an unrecorded certificate must not be served.
func (c *KeyorixCore) AuditTLSACMECertificateObtained(ctx context.Context, domains []string, serial, fingerprint string, notAfter time.Time, directoryHost, replica string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: audit event %q panicked: %v", ErrMutationAuditUnavailable, EventTLSACMECertificateObtained, panicText(r))
		}
	}()
	ok := true
	if !c.emitAudit(ctx, &models.AuditEvent{
		EventType: EventTLSACMECertificateObtained,
		Description: fmt.Sprintf("ACME certificate obtained for %s from %s: serial %s, fingerprint %s, expires %s, replica %s",
			strings.Join(domains, ", "), directoryHost, serial, fingerprint, notAfter.UTC().Format(time.RFC3339), replica),
		Success:   &ok,
		ActorType: "system",
		EventTime: time.Now(),
	}) {
		return fmt.Errorf("%w: audit event %q was not recorded", ErrMutationAuditUnavailable, EventTLSACMECertificateObtained)
	}
	return nil
}
