package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
)

// TestAuditTLSACMECertificateObtained: the ADR-126 2.13 acme event carries its
// type, actor kind system, success, and the domain, notAfter and directory
// host in the description; a write that fails is an error, so the
// certificate is neither stored nor served (fail closed).
func TestAuditTLSACMECertificateObtained(t *testing.T) {
	ms := new(MockStorage)
	var got []*models.AuditEvent
	ms.On("LogAuditEvent", mock.Anything, mock.AnythingOfType("*models.AuditEvent")).
		Run(func(args mock.Arguments) { got = append(got, args.Get(1).(*models.AuditEvent)) }).Return(nil).Once()
	ms.On("LogAuditEvent", mock.Anything, mock.AnythingOfType("*models.AuditEvent")).Return(errors.New("audit store down"))
	c := NewKeyorixCore(ms)

	notAfter := time.Date(2027, 3, 5, 12, 0, 0, 0, time.UTC)
	if err := c.AuditTLSACMECertificateObtained(context.Background(), []string{"demo.keyorix.com"}, "3a7f", "SHA256:ab12", notAfter,
		"acme-v02.api.letsencrypt.org", "node-1"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("%d audit events, want 1", len(got))
	}
	e := got[0]
	if EventTLSACMECertificateObtained != "tls.acme_certificate_obtained" || e.EventType != EventTLSACMECertificateObtained || e.ActorType != "system" || e.Success == nil || !*e.Success {
		t.Fatalf("type %q actor %q success %v", e.EventType, e.ActorType, e.Success)
	}
	for _, w := range []string{"demo.keyorix.com", "acme-v02.api.letsencrypt.org", "2027-03-05T12:00:00Z", "3a7f", "node-1"} {
		if !strings.Contains(e.Description, w) {
			t.Fatalf("description %q lacks %q", e.Description, w)
		}
	}

	err := c.AuditTLSACMECertificateObtained(context.Background(), []string{"demo.keyorix.com"}, "3a80", "SHA256:cd34", notAfter, "x", "node-1")
	if !errors.Is(err, ErrMutationAuditUnavailable) {
		t.Fatalf("a failed audit write must be an error (the certificate is then not served): %v", err)
	}
}

// TestAuditTLSACMECertificateObtained_PanicIsAnError: a panic while recording
// is an error (the certificate is not served), never nil and never a crash.
func TestAuditTLSACMECertificateObtained_PanicIsAnError(t *testing.T) {
	ms := new(MockStorage)
	ms.On("LogAuditEvent", mock.Anything, mock.AnythingOfType("*models.AuditEvent")).Run(func(mock.Arguments) { panic("storage exploded") })
	c := NewKeyorixCore(ms)
	err := c.AuditTLSACMECertificateObtained(context.Background(), []string{"demo.keyorix.com"}, "1", "SHA256:00", time.Now(), "x", "n")
	if !errors.Is(err, ErrMutationAuditUnavailable) {
		t.Fatalf("a panic while recording must be an error: %v", err)
	}
}
