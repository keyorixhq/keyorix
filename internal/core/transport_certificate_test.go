package core

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The control reads the clock from the posture (GeneratedAt), so every boundary
// below is driven by an injected date.
var transportNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func transportPosture(o *TransportCertificateObservation) *CompliancePosture {
	return &CompliancePosture{GeneratedAt: transportNow, TransportCertificate: o}
}

// leafValidFor is a certificate that has `left` of validity remaining at transportNow.
func leafValidFor(left time.Duration) *TransportCertificate {
	return &TransportCertificate{
		NotBefore:    transportNow.Add(-24 * time.Hour),
		NotAfter:     transportNow.Add(left),
		KeyAlgorithm: "ECDSA-P256", KeySizeBits: 256,
		NamesChecked: true,
	}
}

func TestTransportCertificateControl_EachMode(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	missing := leafValidFor(60 * day)
	missing.MissingNames = []string{"10.20.0.5"}
	unnamed := leafValidFor(60 * day)
	unnamed.NamesChecked = false

	tests := []struct {
		name       string
		obs        *TransportCertificateObservation
		want       ControlStatus
		wantDetail string
	}{
		{"no observer: the control cannot see a certificate", nil, ControlStatusUnknown, "observed only inside the running server"},
		{"private-ca, healthy", &TransportCertificateObservation{Source: "private-ca", TLSEnabled: true, Certificate: leafValidFor(60 * day)},
			ControlStatusPass, "certificate from the private CA, ECDSA-P256, expires 2027-02-03 (60 days left)"},
		{"byo, healthy", &TransportCertificateObservation{Source: "byo", TLSEnabled: true, Certificate: leafValidFor(200 * day)},
			ControlStatusPass, "operator (byo)"},
		{"byo, names not covered", &TransportCertificateObservation{Source: "byo", TLSEnabled: true, Certificate: missing},
			ControlStatusGap, "does not cover 10.20.0.5"},
		{"byo, expired", &TransportCertificateObservation{Source: "byo", TLSEnabled: true, Certificate: leafValidFor(-time.Hour)},
			ControlStatusGap, "expired on 2026-12-05"},
		{"proxy: TLS ends outside Keyorix", &TransportCertificateObservation{Source: "proxy"},
			ControlStatusUnknown, "terminated at the proxy"},
		{"acme: no certificate from it is observable", &TransportCertificateObservation{Source: "acme", TLSEnabled: true, Unobservable: "source acme is not served by this build yet"},
			ControlStatusUnknown, "acme is not served"},
		{"legacy with a certificate and no declared names", &TransportCertificateObservation{TLSEnabled: true, Certificate: unnamed},
			ControlStatusPass, "names are not checked"},
		{"legacy, loopback only, no TLS", &TransportCertificateObservation{}, ControlStatusNotConfigured, "loopback only"},
		{"TLS on but the source could not be read", &TransportCertificateObservation{Source: "private-ca", TLSEnabled: true, Unobservable: "private CA: no server certificate is available"},
			ControlStatusUnknown, "no server certificate is available"},
		{"TLS on, unobservable, no reason given", &TransportCertificateObservation{Source: "byo", TLSEnabled: true},
			ControlStatusUnknown, "no certificate could be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := findControl(t, EvaluateControls(transportPosture(tt.obs)), "transport-certificate")
			assert.Equal(t, tt.want, got.Status, "detail: %s", got.Detail)
			assert.Contains(t, got.Detail, tt.wantDetail)
			assert.Equal(t, "Cryptography", got.Area)
			assert.NotEmpty(t, got.Frameworks.ISO27001)
		})
	}
}

// ADR-126 2.12: Pass above 30 days, Gap below 7, and the validity window itself.
func TestTransportCertificateControl_ExpiryBoundaries(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	tests := []struct {
		name string
		left time.Duration
		want ControlStatus
		note string
	}{
		{"expired a second ago", -time.Second, ControlStatusGap, "expired on"},
		{"one second short of 7 days", 7*day - time.Second, ControlStatusGap, "expires in 6 days"},
		{"exactly 7 days", 7 * day, ControlStatusPass, "renew soon"},
		{"29 days", 29 * day, ControlStatusPass, "renew soon"},
		{"exactly 30 days", 30 * day, ControlStatusPass, "30 days left"},
		{"a year", 365 * day, ControlStatusPass, "365 days left"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := &TransportCertificateObservation{Source: "byo", TLSEnabled: true, Certificate: leafValidFor(tt.left)}
			got := findControl(t, EvaluateControls(transportPosture(o)), "transport-certificate")
			assert.Equal(t, tt.want, got.Status, "detail: %s", got.Detail)
			assert.Contains(t, got.Detail, tt.note)
			if tt.left >= 30*day {
				assert.NotContains(t, got.Detail, "renew soon")
			}
		})
	}

	t.Run("not valid yet", func(t *testing.T) {
		t.Parallel()
		leaf := leafValidFor(90 * day)
		leaf.NotBefore = transportNow.Add(time.Hour)
		o := &TransportCertificateObservation{Source: "byo", TLSEnabled: true, Certificate: leaf}
		got := findControl(t, EvaluateControls(transportPosture(o)), "transport-certificate")
		assert.Equal(t, ControlStatusGap, got.Status)
		assert.Contains(t, got.Detail, "not valid until")
	})

	t.Run("the same certificate flips with the injected clock", func(t *testing.T) {
		t.Parallel()
		leaf := leafValidFor(40 * day)
		o := &TransportCertificateObservation{Source: "private-ca", TLSEnabled: true, Certificate: leaf}
		p := transportPosture(o)
		assert.Equal(t, ControlStatusPass, findControl(t, EvaluateControls(p), "transport-certificate").Status)
		p.GeneratedAt = leaf.NotAfter.Add(-6 * day)
		assert.Equal(t, ControlStatusGap, findControl(t, EvaluateControls(p), "transport-certificate").Status)
		p.GeneratedAt = leaf.NotAfter.Add(time.Second)
		assert.Equal(t, ControlStatusGap, findControl(t, EvaluateControls(p), "transport-certificate").Status)
	})
}

// #5080: while cleartext is still allowed (the upgrade grace period) the control
// is an explicit deviation naming when it ends, never a pass; once the grace period
// is over it is a plain gap with no grace wording; a healthy certificate elsewhere
// does not hide it.
func TestTransportCertificateControl_CleartextGrace(t *testing.T) {
	t.Parallel()
	where := []string{"the HTTP listener on 0.0.0.0"}
	healthy := leafValidFor(300 * 24 * time.Hour)

	t.Run("inside the grace period: deviation with the end", func(t *testing.T) {
		t.Parallel()
		o := &TransportCertificateObservation{TLSEnabled: false, CleartextListeners: where, CleartextGraceEndsRelease: "v0.100.0"}
		got := findControl(t, EvaluateControls(transportPosture(o)), "transport-certificate")
		assert.Equal(t, ControlStatusGap, got.Status)
		assert.Contains(t, got.Detail, "DEVIATION")
		assert.Contains(t, got.Detail, "ends with release v0.100.0")
		assert.Contains(t, got.Detail, "the HTTP listener on 0.0.0.0")
	})
	t.Run("after the grace period: a plain gap", func(t *testing.T) {
		t.Parallel()
		o := &TransportCertificateObservation{CleartextListeners: where}
		got := findControl(t, EvaluateControls(transportPosture(o)), "transport-certificate")
		assert.Equal(t, ControlStatusGap, got.Status)
		assert.NotContains(t, got.Detail, "DEVIATION")
		assert.NotContains(t, got.Detail, "grace")
		assert.Contains(t, got.Detail, "serves cleartext")
	})
	t.Run("a healthy certificate on the other listener does not hide cleartext", func(t *testing.T) {
		t.Parallel()
		o := &TransportCertificateObservation{Source: "byo", TLSEnabled: true, Certificate: healthy, CleartextListeners: []string{"the gRPC listener on 0.0.0.0"}, CleartextGraceEndsRelease: "v0.100.0"}
		got := findControl(t, EvaluateControls(transportPosture(o)), "transport-certificate")
		assert.Equal(t, ControlStatusGap, got.Status)
		assert.Contains(t, got.Detail, "DEVIATION")
	})
}

// The setter wires a real posture: GetComplianceControls carries the control with
// the observer's verdict, and the count tallies still add up.
func TestGetComplianceControls_TransportCertificateFromObserver(t *testing.T) {
	t.Parallel()
	c, _, _ := newEvidenceExportCore(t)
	c.SetClockForTesting(func() time.Time { return transportNow })

	got, err := c.GetComplianceControls(context.Background())
	require.NoError(t, err)
	assert.Equal(t, ControlStatusUnknown, findControl(t, got.Controls, "transport-certificate").Status, "no observer installed")

	c.SetTransportCertificateObserver(func() TransportCertificateObservation {
		return TransportCertificateObservation{Source: "private-ca", TLSEnabled: true, Certificate: leafValidFor(90 * 24 * time.Hour)}
	})
	got, err = c.GetComplianceControls(context.Background())
	require.NoError(t, err)
	ctrl := findControl(t, got.Controls, "transport-certificate")
	assert.Equal(t, ControlStatusPass, ctrl.Status, "detail: %s", ctrl.Detail)
	assert.Equal(t, got.Summary.Total, got.Summary.Pass+got.Summary.Gap+got.Summary.NotConfigured+got.Summary.Unknown+got.Summary.PartiallyEvaluated)
}

// The observation is not part of the posture's wire shape: adding the control
// changes no response schema.
func TestCompliancePosture_TransportCertificateNotSerialised(t *testing.T) {
	t.Parallel()
	p := transportPosture(&TransportCertificateObservation{Source: "byo", Certificate: leafValidFor(time.Hour)})
	b, err := json.Marshal(p)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "transport")
	assert.NotContains(t, string(b), "ECDSA")
}
