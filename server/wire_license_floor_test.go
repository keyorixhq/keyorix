package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// LICENSE-HARDEN-1 F3: the server's licence gate is never judged below the build date of the
// binary.

// TestWireLicense_TimeFloorJudgesSetBackClock is F3 on the server path: the gate built at
// start carries the binary's build date as its floor, so with no clock mark at all (a fresh
// or restored database, or the row deleted) a licence that expired before the build date
// stays expired on a clock set back to when it was valid, and the status line says why.
func TestWireLicense_TimeFloorJudgesSetBackClock(t *testing.T) {
	tok, reg := grantingLicence(t) // valid for 180 days from now
	cfg := &config.Config{}
	cfg.License.DeploymentID = "dep-1"
	require.True(t, buildLicenseGate(cfg, tok, reg).HasFeature(licenseverify.FeatureBilling), "premise: the host clock sees an in-date licence")

	prev := licenseTimeFloor
	t.Cleanup(func() { licenseTimeFloor = prev })
	licenseTimeFloor = func() time.Time { return time.Now().Add(365 * 24 * time.Hour) } // a binary built after the licence and its grace ran out
	gate := buildLicenseGate(cfg, tok, reg)

	st := gate.Status()
	assert.Equal(t, licenseverify.StateExpired, st.State)
	assert.False(t, gate.HasFeature(licenseverify.FeatureBilling))
	out := captureLicenseLog(t, func() { logLicenseStatus(st) })
	assert.Contains(t, out, "community baseline (state expired)")
	assert.Contains(t, out, "the build date of this binary")
	assert.Contains(t, out, "set back")
}

// TestWireLicense_DefaultFloorIsBuildDate: the production floor is BuildTimeFloor of the
// injected build date, never earlier than MinTimeFloor.
func TestWireLicense_DefaultFloorIsBuildDate(t *testing.T) {
	f := licenseTimeFloor()
	assert.False(t, f.Before(licenseverify.MinTimeFloor), "floor %s", f)
}

// TestLogLicenseStatus_GrantingLicenceShowsWarning: a licence that grants while judged at a
// floor or mark prints the WARNING on its line, not only in /license status.
func TestLogLicenseStatus_GrantingLicenceShowsWarning(t *testing.T) {
	out := captureLicenseLog(t, func() {
		logLicenseStatus(licenseverify.Status{State: licenseverify.StateActive, Licensee: "Acme", Plan: "test-plan", Reason: "WARNING: this host's clock is earlier than the build date"})
	})
	assert.Contains(t, out, "License: Acme (test-plan) — state active")
	assert.Contains(t, out, "WARNING: this host's clock")
}
