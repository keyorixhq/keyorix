package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/pkg/bundleverify"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// SECREVIEW-TAILS-JAN01-1 (LICENSE-HARDEN-1 leftover): with license.bundle_dest set, the
// server never judges the licence below the signed release date of the last bundle import
// recorded there, when that record verifies; otherwise the build date stays the floor and a
// WARNING names the directory. It never lowers the floor.

// writeImportRecord writes the record `keyorix bundle import` leaves in dest, a manifest
// released at released signed by an update key added to reg.
func writeImportRecord(t *testing.T, reg *trust.KeyRegistry, dest string, released time.Time) {
	t.Helper()
	pub, priv, err := trust.GenerateKey()
	require.NoError(t, err)
	require.NoError(t, reg.Add(trust.PurposeUpdate, "upd-1", pub))
	m := &bundleverify.Manifest{Format: bundleverify.ManifestFormat, Product: bundleverify.Product,
		ServerVariant: bundleverify.VariantStandard, Version: "1.1.0", ReleasedAt: released, KeyID: "upd-1"}
	sig, err := bundleverify.Sign(m, priv)
	require.NoError(t, err)
	mb, err := m.MarshalCanonical()
	require.NoError(t, err)
	b, err := json.Marshal(map[string]string{
		"manifest":  base64.StdEncoding.EncodeToString(mb),
		"signature": base64.StdEncoding.EncodeToString(sig),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dest, ".keyorix-manifest.signed"), b, 0o600))
}

// useOldBuildFloor makes the build-date floor lie far behind the licence's dates.
func useOldBuildFloor(t *testing.T) {
	prev := licenseTimeFloor
	t.Cleanup(func() { licenseTimeFloor = prev })
	licenseTimeFloor = func() time.Time { return licenseverify.MinTimeFloor }
}

// TestWireLicense_BundleDestReleaseDateIsFloor: a licence whose grace ran out before the
// release date of the last verified import stays expired on a clock set back to when it was
// valid (still after the build date), and the status names the release date.
func TestWireLicense_BundleDestReleaseDateIsFloor(t *testing.T) {
	useOldBuildFloor(t)
	tok, reg := grantingLicence(t) // valid for 180 days from now, grace 14 days
	dest := t.TempDir()
	writeImportRecord(t, reg, dest, time.Now().Add(365*24*time.Hour))
	cfg := &config.Config{}
	cfg.License.DeploymentID = "dep-1"
	require.True(t, buildLicenseGate(cfg, tok, reg).HasFeature(licenseverify.FeatureBilling), "premise: without bundle_dest the licence grants")

	cfg.License.BundleDest = dest
	gate := buildLicenseGate(cfg, tok, reg)
	st := gate.Status()
	assert.Equal(t, licenseverify.StateExpired, st.State)
	assert.False(t, gate.HasFeature(licenseverify.FeatureBilling))
	assert.Contains(t, st.Reason, "license.bundle_dest")
	assert.Contains(t, st.Reason, "set back")
}

// TestWireLicense_BundleDestUnverifiedKeepsBuildFloor: a bundle_dest that is missing, holds no
// record, or holds a record whose signature does not verify never raises the floor and never
// lowers it; a WARNING names the directory.
func TestWireLicense_BundleDestUnverifiedKeepsBuildFloor(t *testing.T) {
	tok, reg := grantingLicence(t)
	forged := t.TempDir()
	writeImportRecord(t, trust.NewRegistry(), forged, time.Now().Add(365*24*time.Hour)) // signed by a key reg does not trust
	// A FIFO where the record should be must not hang the boot: open(2) on it would wait for a writer.
	fifo := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(fifo, ".keyorix-manifest.signed"), 0o600))
	// A record far larger than any real one is refused, not buffered.
	huge := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(huge, ".keyorix-manifest.signed"), make([]byte, 5<<20), 0o600))
	for name, dest := range map[string]string{
		"missing dir": filepath.Join(t.TempDir(), "absent"),
		"no record":   t.TempDir(),
		"forged":      forged,
		"fifo record": fifo,
		"huge record": huge,
	} {
		t.Run(name, func(t *testing.T) {
			useOldBuildFloor(t)
			cfg := &config.Config{}
			cfg.License.DeploymentID = "dep-1"
			cfg.License.BundleDest = dest
			var gate interface{ HasFeature(string) bool }
			var out string
			done := make(chan struct{})
			go func() {
				defer close(done)
				out = captureLicenseLog(t, func() { gate = buildLicenseGate(cfg, tok, reg) })
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("buildLicenseGate still blocked after 30s: the record read hangs the boot")
			}
			assert.True(t, gate.HasFeature(licenseverify.FeatureBilling), "an unverified record raises nothing")
			assert.Contains(t, out, "WARNING: license.bundle_dest")
			assert.Contains(t, out, "the build date of this binary")
		})
	}

	// It never lowers the floor: a verified release older than the build date leaves the build date.
	prev := licenseTimeFloor
	t.Cleanup(func() { licenseTimeFloor = prev })
	licenseTimeFloor = func() time.Time { return time.Now().Add(365 * 24 * time.Hour) }
	dest := t.TempDir()
	writeImportRecord(t, reg, dest, licenseverify.MinTimeFloor)
	cfg := &config.Config{}
	cfg.License.DeploymentID = "dep-1"
	cfg.License.BundleDest = dest
	st := buildLicenseGate(cfg, tok, reg).Status()
	assert.Equal(t, licenseverify.StateExpired, st.State)
	assert.Contains(t, st.Reason, "the build date of this binary")
}
