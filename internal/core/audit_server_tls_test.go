package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/mock"
)

// TestAuditServerTLSEvents: the two ADR-126 2.13 events the byo reloader
// records carry their type, actor kind system, the right success flag, and the
// listener, fingerprint or reason in the description.
func TestAuditServerTLSEvents(t *testing.T) {
	ms := new(MockStorage)
	var got []*models.AuditEvent
	ms.On("LogAuditEvent", mock.Anything, mock.AnythingOfType("*models.AuditEvent")).
		Run(func(args mock.Arguments) { got = append(got, args.Get(1).(*models.AuditEvent)) }).Return(nil)
	c := NewKeyorixCore(ms)

	c.AuditTLSCertReloaded(context.Background(), "HTTP", "SHA256:AA:BB", time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC))
	c.AuditTLSReloadRejected(context.Background(), "gRPC", "weak-key", "the certificate has an RSA key of 1024 bits")

	if len(got) != 2 {
		t.Fatalf("%d audit events, want 2", len(got))
	}
	for i, want := range []struct {
		typ     string
		success bool
		words   []string
	}{
		{EventTLSCertReloaded, true, []string{"HTTP", "SHA256:AA:BB", "2027-06-01T00:00:00Z"}},
		{EventTLSReloadRejected, false, []string{"gRPC", "weak-key", "1024 bits", "previous certificate is still served"}},
	} {
		e := got[i]
		if e.EventType != want.typ || e.ActorType != "system" || e.Success == nil || *e.Success != want.success {
			t.Fatalf("event %d: type %q actor %q success %v; want %q system %v", i, e.EventType, e.ActorType, e.Success, want.typ, want.success)
		}
		for _, w := range want.words {
			if !strings.Contains(e.Description, w) {
				t.Fatalf("event %d description %q lacks %q", i, e.Description, w)
			}
		}
	}
}
