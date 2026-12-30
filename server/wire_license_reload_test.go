package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/license"
	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// LICENSE-HARDEN-1 F6: the licence file is re-read every license.ClockMarkInterval; a
// replacement is used without a restart, and a file caught missing or half written during a
// replacement never drops the licence in use.

// reloaderOver returns a reloader over a real file at a temporary path holding tok, with a
// gate built from it, logging into a slice.
func reloaderOver(t *testing.T, tok string, reg *trust.KeyRegistry) (*licenseFileReloader, string, *[]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "license.jwt")
	require.NoError(t, os.WriteFile(path, []byte(tok+"\n"), 0o600))
	var logs []string
	r := &licenseFileReloader{
		path: path, gate: license.NewGate(tok, reg, "dep-1", 0), reg: reg, content: tok, read: readLicenseToken,
		logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) },
	}
	return r, path, &logs
}

// secondLicence is another granting licence signed by the same key, with a different plan.
func secondLicence(t *testing.T, reg *trust.KeyRegistry) string {
	t.Helper()
	pub, priv, err := trust.GenerateKey()
	require.NoError(t, err)
	require.NoError(t, reg.Add(trust.PurposeLicense, "lic-2", pub))
	tok, err := licenseverify.Issue(licenseverify.License{
		Licensee: "Acme", Plan: "renewed", Features: []string{licenseverify.FeatureBilling},
		IssuedAt: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour),
		DeploymentID: "dep-1", KeyID: "lic-2",
	}, priv)
	require.NoError(t, err)
	return tok
}

// TestLicenseFileReload_ReplacedLicenceIsUsedWithoutRestart: a renewed licence written over
// the file is in use after one reload, and the new state line is logged.
func TestLicenseFileReload_ReplacedLicenceIsUsedWithoutRestart(t *testing.T) {
	tok, reg := grantingLicence(t)
	r, path, logs := reloaderOver(t, tok, reg)
	assert.False(t, r.reload(), "unchanged content changes nothing")
	assert.Empty(t, *logs)

	renewed := secondLicence(t, reg)
	require.NoError(t, os.WriteFile(path, []byte(renewed), 0o600))
	swapped := false
	out := captureLicenseLog(t, func() { swapped = r.reload() })
	require.True(t, swapped)
	assert.Equal(t, renewed, r.gate.Token())
	assert.Equal(t, "renewed", r.gate.Status().Plan)
	assert.Contains(t, out, "License: Acme (renewed) — state active", "the new state line is logged")
	assert.Contains(t, (*logs)[len(*logs)-1], "changed; the licence in it is now in use")
}

// TestLicenseFileReload_MissingFileKeepsLicence: a replacement that removes the file before
// writing the new one leaves the licence in use, logs once, and the new file is picked up.
func TestLicenseFileReload_MissingFileKeepsLicence(t *testing.T) {
	tok, reg := grantingLicence(t)
	r, path, logs := reloaderOver(t, tok, reg)
	require.NoError(t, os.Remove(path))
	for range 3 {
		assert.False(t, r.reload())
		assert.True(t, r.gate.HasFeature(licenseverify.FeatureBilling), "a missing file must not drop a valid licence")
	}
	require.Len(t, *logs, 1, "logged once, got %q", *logs)
	assert.Contains(t, (*logs)[0], "WARNING")
	assert.Contains(t, (*logs)[0], "keeping the licence read earlier (state active)")

	renewed := secondLicence(t, reg)
	require.NoError(t, os.WriteFile(path, []byte(renewed), 0o600))
	captureLicenseLog(t, func() { assert.True(t, r.reload()) })
	assert.Equal(t, renewed, r.gate.Token())
	assert.Contains(t, *logs, "License file \""+path+"\" is readable again")
}

// TestLicenseFileReload_HalfWrittenFileKeepsLicence: a file caught half written (a prefix of
// the new token, or empty) does not replace the licence; when the writer finishes, the full
// token is adopted at the next reload.
func TestLicenseFileReload_HalfWrittenFileKeepsLicence(t *testing.T) {
	tok, reg := grantingLicence(t)
	renewed := secondLicence(t, reg)
	for name, partial := range map[string]string{"prefix": renewed[:len(renewed)/2], "signature cut": renewed[:len(renewed)-5], "empty": ""} {
		t.Run(name, func(t *testing.T) {
			r, path, logs := reloaderOver(t, tok, reg)
			require.NoError(t, os.WriteFile(path, []byte(partial), 0o600))
			assert.False(t, r.reload())
			assert.Equal(t, tok, r.gate.Token())
			assert.True(t, r.gate.HasFeature(licenseverify.FeatureBilling), "a half-written file must not drop a valid licence")
			require.Len(t, *logs, 1)
			assert.Contains(t, (*logs)[0], "does not hold a valid signed licence")

			require.NoError(t, os.WriteFile(path, []byte(renewed), 0o600))
			captureLicenseLog(t, func() { assert.True(t, r.reload()) })
			assert.Equal(t, renewed, r.gate.Token())
		})
	}
}

// TestLicenseFileReload_InvalidContentThatStaysIsAdopted: content that is not a valid licence
// but reads the same at two reloads in a row is what a restart would read, so it is adopted
// (an operator who empties the file or installs a foreign licence gets the same verdict as
// after a restart, one interval later).
func TestLicenseFileReload_InvalidContentThatStaysIsAdopted(t *testing.T) {
	tok, reg := grantingLicence(t)
	foreign, _ := grantingLicence(t) // signed by a key reg does not trust
	for name, content := range map[string]string{"emptied": "", "foreign key": foreign, "garbage": "not-a-token"} {
		t.Run(name, func(t *testing.T) {
			r, path, _ := reloaderOver(t, tok, reg)
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			assert.False(t, r.reload(), "first sighting: kept")
			out := captureLicenseLog(t, func() { assert.True(t, r.reload(), "same content at the next reload: adopted") })
			assert.Equal(t, content, r.gate.Token())
			assert.False(t, r.gate.HasFeature(licenseverify.FeatureBilling))
			assert.Contains(t, out, "community baseline")
		})
	}
}

// TestLicenseFileReload_ChangingGarbageNeverAdopted: invalid content that changes between
// reloads (a writer still at work) is never adopted.
func TestLicenseFileReload_ChangingGarbageNeverAdopted(t *testing.T) {
	tok, reg := grantingLicence(t)
	r, path, _ := reloaderOver(t, tok, reg)
	for i := range 5 {
		require.NoError(t, os.WriteFile(path, []byte(tok[:10+i]), 0o600))
		assert.False(t, r.reload())
	}
	assert.Equal(t, tok, r.gate.Token())
}

// TestLicenseFileReload_ReadFaultKeepsLicence: any read error (not only a missing file) keeps
// the licence in use.
func TestLicenseFileReload_ReadFaultKeepsLicence(t *testing.T) {
	tok, reg := grantingLicence(t)
	r, _, logs := reloaderOver(t, tok, reg)
	r.read = func(string) (string, error) { return "", errors.New("permission denied") }
	assert.False(t, r.reload())
	assert.True(t, r.gate.HasFeature(licenseverify.FeatureBilling))
	assert.Contains(t, (*logs)[0], "permission denied")
}

// TestLicenseFileTick_ReloadsThenRecordsFingerprint: one run of the license_file job picks up
// a replaced licence and records the new licence's fingerprint (F6 then F7); a storage fault
// is a job failure that leaves the reloaded licence in use.
func TestLicenseFileTick_ReloadsThenRecordsFingerprint(t *testing.T) {
	tok, reg := grantingLicence(t)
	r, path, _ := reloaderOver(t, tok, reg)
	renewed := secondLicence(t, reg)
	require.NoError(t, os.WriteFile(path, []byte(renewed), 0o600))
	store := &clockMarkStore{}
	job := &licenseFingerprintJob{keeper: license.NewFingerprintKeeper(store), gate: r.gate}

	var outcome middleware.SchedulerOutcome
	captureLicenseLog(t, func() { outcome = licenseFileTick(context.Background(), r, job) })
	assert.Equal(t, middleware.SchedulerSuccess, outcome)
	assert.Equal(t, renewed, r.gate.Token())
	want := license.FingerprintOf(renewed, r.gate.Status())
	assert.Contains(t, store.val, want.TokenSHA256, "the fingerprint recorded is the reloaded licence's")
	assert.NotContains(t, store.val, renewed, "never the token itself")

	failing := &licenseFingerprintJob{keeper: license.NewFingerprintKeeper(&clockMarkStore{readErr: errors.New("database is down")}), gate: r.gate}
	captureLicenseLog(t, func() { outcome = licenseFileTick(context.Background(), nil, failing) })
	assert.Equal(t, middleware.SchedulerFailure, outcome)
	assert.True(t, r.gate.HasFeature(licenseverify.FeatureBilling))
}
