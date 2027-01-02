package cmd

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
)

// LICENSE-HARDEN-1: `bundle import` judges its licence never below this CLI's build date or
// the release date of the last verified import in --dest (F3, SUPPLY-1 F5), with the
// server's grace period when --server-config names the server's config (F5).

var floorT = time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)

// useLicence writes a licence signed by the fixture's licence key and points --license at it.
func useLicence(t *testing.T, issued, notAfter time.Time) {
	t.Helper()
	licPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	token, err := licenseverify.Issue(licenseverify.License{
		Licensee: "test", Plan: "test-plan", Features: []string{licenseverify.FeatureAirgapUpdates},
		IssuedAt: issued, NotAfter: notAfter, KeyID: "lic-test",
	}, licPriv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "license.jwt")
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	bundleImportLicense = p
}

func checkLicence(t *testing.T) (stderr string, err error) {
	t.Helper()
	reg, rerr := bundleTrustRegistry()
	if rerr != nil {
		t.Fatal(rerr)
	}
	_, stderr = captureStdoutAndStderr(t, func() { err = requireAirgapUpdates(reg) })
	return stderr, err
}

// TestBundleImportLicence_BuildDateFloor is E-RESTORE-1 on the CLI, which keeps no clock mark
// at all: a licence that expired (grace included) before this CLI was built is refused on a
// clock set back to when it was valid, and the refusal names the clock and the build date.
func TestBundleImportLicence_BuildDateFloor(t *testing.T) {
	newBundleCLIFixture(t, "1.0.0")
	useLicence(t, floorT.Add(-400*24*time.Hour), floorT.Add(-40*24*time.Hour))
	setBundleVar(t, &bundleLicenseNow, func() time.Time { return floorT.Add(-100 * 24 * time.Hour) })

	setBundleVar(t, &bundleBuildFloor, func() time.Time { return time.Time{} })
	if _, err := checkLicence(t); err != nil {
		t.Fatalf("premise: without a floor the set-back clock revives the licence: %v", err)
	}
	bundleBuildFloor = func() time.Time { return floorT }
	_, err := checkLicence(t)
	if err == nil {
		t.Fatal("a licence expired before this CLI was built must be refused on a set-back clock")
	}
	for _, want := range []string{"expired", "WARNING", "the build date of this CLI", "set back"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal must contain %q: %v", want, err)
		}
	}
}

// TestBundleImportLicence_InDateAtFloorGrantsWithWarning: a clock behind the build date never
// refuses a licence in date at it, and the WARNING is printed.
func TestBundleImportLicence_InDateAtFloorGrantsWithWarning(t *testing.T) {
	newBundleCLIFixture(t, "1.0.0")
	useLicence(t, floorT.Add(-24*time.Hour), floorT.Add(300*24*time.Hour))
	setBundleVar(t, &bundleLicenseNow, func() time.Time { return floorT.Add(-1000 * 24 * time.Hour) }) // dead RTC battery
	setBundleVar(t, &bundleBuildFloor, func() time.Time { return floorT })
	stderr, err := checkLicence(t)
	if err != nil {
		t.Fatalf("in date at the floor must grant: %v", err)
	}
	if !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, "the build date of this CLI") {
		t.Fatalf("the clock below the floor must be named on stderr, got %q", stderr)
	}
}

// TestBundleImportLicence_LastVerifiedImportFloor: with an old build date, the release date
// of the last verified import in --dest is the floor; a forged record raises nothing.
func TestBundleImportLicence_LastVerifiedImportFloor(t *testing.T) {
	f := newBundleCLIFixture(t, "1.0.0")
	dest := filepath.Join(t.TempDir(), "stage")
	released := floorT.Add(-11 * 24 * time.Hour)
	if _, _, err := f.importInto(dest, f.bundle("1.1.0", released, map[string]string{"charts/a.tgz": "a"})); err != nil {
		t.Fatalf("premise import: %v", err)
	}
	setBundleVar(t, &bundleBuildFloor, func() time.Time { return licenseverify.MinTimeFloor })
	useLicence(t, floorT.Add(-400*24*time.Hour), floorT.Add(-40*24*time.Hour)) // grace over at T-26d, before the release
	setBundleVar(t, &bundleLicenseNow, func() time.Time { return floorT.Add(-100 * 24 * time.Hour) })
	bundleImportDest = dest
	_, err := checkLicence(t)
	if err == nil || !strings.Contains(err.Error(), "the release date of the last verified import in --dest") {
		t.Fatalf("the verified import's release date must be the floor: %v", err)
	}

	// A record whose signature does not verify gives no floor (the build date stays). The
	// install-state record of the import above keeps its release date outside --dest
	// (BUNDLE-DEST-ROLLBACK-1), so point the CLI at an empty install-state directory: only the
	// forged record in --dest is judged here.
	t.Setenv("KEYORIX_BUNDLE_STATE_DIR", t.TempDir())
	rec := filepath.Join(dest, ".keyorix-manifest.signed")
	b, rerr := os.ReadFile(rec)
	if rerr != nil {
		t.Fatal(rerr)
	}
	forged := strings.Replace(string(b), `"signature":"`, `"signature":"AAAA`, 1)
	if err := os.WriteFile(rec, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkLicence(t); err != nil {
		t.Fatalf("a forged record must not raise the floor: %v", err)
	}
}

// TestBundleImportHelp_NoLongerClaimsNoClockCheck: the help names the floor and the flag.
func TestBundleImportHelp_NoLongerClaimsNoClockCheck(t *testing.T) {
	for _, want := range []string{"build date", "release date of the last verified import", "--server-config", "license.grace_hours"} {
		if !strings.Contains(bundleImportCmd.Long, want) {
			t.Fatalf("bundle import help must mention %q", want)
		}
	}
}
