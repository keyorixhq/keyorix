package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// LICENSE-TAILS-1: the licence-signing key's validity end is judged at the gate's time floor
// (the build date of this binary), not on the host clock alone.

// datedKeyLicence is a licence valid for 180 days from now, signed by a key trusted until
// lastDay.
func datedKeyLicence(t *testing.T, lastDay time.Time) (string, *trust.KeyRegistry) {
	t.Helper()
	pub, priv, err := trust.GenerateKey()
	require.NoError(t, err)
	reg := trust.NewRegistry()
	require.NoError(t, reg.AddValidUntil(trust.PurposeLicense, "lic-dated", pub, lastDay))
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "Acme", Plan: "enterprise", Features: []string{licenseverify.FeatureBilling},
		IssuedAt: time.Now().Add(-30 * 24 * time.Hour), NotAfter: time.Now().Add(180 * 24 * time.Hour),
		DeploymentID: "dep-1", KeyID: "lic-dated",
	}, priv)
	require.NoError(t, err)
	return tok, reg
}

func setLicenseTimeFloor(t *testing.T, floor time.Time) {
	t.Helper()
	prev := licenseTimeFloor
	t.Cleanup(func() { licenseTimeFloor = prev })
	licenseTimeFloor = func() time.Time { return floor }
}

// TestWireLicense_KeyExpiredBeforeFloorStaysExpired: a licence whose signing key ran out before
// the build date grants nothing on a clock that reads earlier (set back to when the key was in
// date), although the licence itself is in date at the floor.
func TestWireLicense_KeyExpiredBeforeFloorStaysExpired(t *testing.T) {
	tok, reg := datedKeyLicence(t, time.Now().Add(30*24*time.Hour))
	cfg := &config.Config{}
	cfg.License.DeploymentID = "dep-1"
	setLicenseTimeFloor(t, time.Now().Add(60*24*time.Hour)) // a binary built after the key's last day

	gate := buildLicenseGate(cfg, tok, reg)
	st := gate.Status()
	assert.False(t, gate.HasFeature(licenseverify.FeatureBilling), "a key expired at the floor must not grant: %+v", st)
	assert.Equal(t, licenseverify.StateInvalid, st.State)
	assert.Contains(t, st.Reason, "past its validity end")
	assert.Contains(t, st.Reason, "time floor")
}

// TestWireLicense_KeyInDateAtFloorKeepsGranting: a clock behind the floor never removes a key
// that is in date at the floor.
func TestWireLicense_KeyInDateAtFloorKeepsGranting(t *testing.T) {
	tok, reg := datedKeyLicence(t, time.Now().Add(90*24*time.Hour))
	cfg := &config.Config{}
	cfg.License.DeploymentID = "dep-1"
	setLicenseTimeFloor(t, time.Now().Add(60*24*time.Hour))

	gate := buildLicenseGate(cfg, tok, reg)
	require.True(t, gate.HasFeature(licenseverify.FeatureBilling), "%+v", gate.Status())
}
