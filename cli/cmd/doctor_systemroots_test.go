package cmd

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

// A wrong-name verdict whose chain verifies only against the system roots comes from any
// domain owner's certificate: doctor must not turn its name into "use https://<name>". The
// verdict is fed in directly because the system pool cannot be given a test CA on every platform.
func TestDoctor_TLS_WrongNameSystemRootsNoURL(t *testing.T) {
	tr := apiclient.TLSReport{
		Host:                "kx.corp:8443",
		TrustSource:         "system roots",
		NameMismatch:        "the certificate is not for the host you connected to (kx.corp)",
		NameFromSystemRoots: true,
		Chain:               []apiclient.CertInfo{{Subject: "CN=kx-login.example", DNSNames: []string{"kx-login.example"}}},
	}
	rep := &doctorReport{}
	doctorTLSUnverified(rep, tr, "https://kx.corp:8443", "", "")

	c := rep.check(t, "tls")
	if c.Status != doctorFail {
		t.Fatalf("tls: %+v", c)
	}
	if strings.Contains(c.NextStep, "use https://") || strings.Contains(c.NextStep, "kx-login.example") {
		t.Errorf("next step turns a system-roots certificate name into a URL to use: %s", c.NextStep)
	}
	for _, want := range []string{"correct server URL", "server.certificates.names"} {
		if !strings.Contains(c.NextStep, want) {
			t.Errorf("next step lacks %q: %s", want, c.NextStep)
		}
	}
}
