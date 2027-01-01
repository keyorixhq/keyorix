package cmd

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/licenseverify"
	"github.com/keyorixhq/keyorix/pkg/trust"
)

// LICENSE-TAILS-1: `bundle verify` and `bundle import` judge the update key's validity end at
// the floor the licence is judged at (this CLI's build date; for import, raised to the release
// date of the last verified import in --dest), not on the host clock alone.

// useDatedUpdateKey swaps the fixture's registry for one whose update key is trusted until
// lastDay (same key pair, so the fixture's bundles verify against it).
func useDatedUpdateKey(t *testing.T, lastDay time.Time) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	licPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	reg := trust.NewRegistry()
	if err := reg.AddValidUntil(trust.PurposeUpdate, "upd-test", priv.Public().(ed25519.PublicKey), lastDay); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(trust.PurposeLicense, "lic-test", licPriv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	setBundleVar(t, &bundleTrustRegistry, func() (*trust.KeyRegistry, error) { return reg, nil })
}

// TestBundleKeyFloor_ExpiredAtBuildDateRefused: an update key whose last day is before this
// CLI's build date is refused by verify and import, although the host clock (set back) still
// reads a day the key was in date; nothing is staged.
func TestBundleKeyFloor_ExpiredAtBuildDateRefused(t *testing.T) {
	f := newBundleCLIFixture(t, "1.0.0")
	useDatedUpdateKey(t, time.Now().Add(30*24*time.Hour))
	b := f.bundle("1.1.0", time.Now(), map[string]string{"charts/a.tgz": "a"})

	setBundleVar(t, &bundleBuildFloor, func() time.Time { return licenseverify.MinTimeFloor })
	if _, _, err := f.importInto(filepath.Join(t.TempDir(), "premise"), b); err != nil {
		t.Fatalf("premise: the key is in date by the host clock: %v", err)
	}

	bundleBuildFloor = func() time.Time { return time.Now().Add(60 * 24 * time.Hour) }
	var err error
	captureStdoutAndStderr(t, func() { err = runBundleVerify(bundleVerifyCmd, []string{b}) })
	if err == nil || !strings.Contains(err.Error(), "past its validity end") || !strings.Contains(err.Error(), "time floor") {
		t.Fatalf("bundle verify must refuse a key expired at the build date: %v", err)
	}
	_, _, err = f.importInto(filepath.Join(t.TempDir(), "stage"), b)
	if err == nil || !strings.Contains(err.Error(), "past its validity end") || !strings.Contains(err.Error(), "time floor") {
		t.Fatalf("bundle import must refuse a key expired at the build date: %v", err)
	}
}

// TestBundleKeyFloor_LastVerifiedImportRaisesFloor: with an old build date, the release date
// of the last verified import in --dest is the floor for the key too.
func TestBundleKeyFloor_LastVerifiedImportRaisesFloor(t *testing.T) {
	f := newBundleCLIFixture(t, "1.0.0")
	useDatedUpdateKey(t, time.Now().Add(30*24*time.Hour))
	setBundleVar(t, &bundleBuildFloor, func() time.Time { return licenseverify.MinTimeFloor })
	dest := filepath.Join(t.TempDir(), "stage")
	// A release signed (while the key was in date) with a date after the key's last day.
	if _, _, err := f.importInto(dest, f.bundle("1.1.0", time.Now().Add(45*24*time.Hour), map[string]string{"charts/a.tgz": "a"})); err != nil {
		t.Fatalf("premise import: %v", err)
	}
	_, _, err := f.importInto(dest, f.bundle("1.2.0", time.Now(), map[string]string{"charts/a.tgz": "b"}))
	if err == nil || !strings.Contains(err.Error(), "past its validity end") {
		t.Fatalf("a key expired at the last verified import's release date must be refused: %v", err)
	}
}

// TestBundleKeyFloor_InDateAtFloorImports: a clock behind the floor never refuses a key that
// is in date at the floor.
func TestBundleKeyFloor_InDateAtFloorImports(t *testing.T) {
	f := newBundleCLIFixture(t, "1.0.0")
	useDatedUpdateKey(t, time.Now().Add(90*24*time.Hour))
	setBundleVar(t, &bundleBuildFloor, func() time.Time { return time.Now().Add(60 * 24 * time.Hour) })
	if _, _, err := f.importInto(filepath.Join(t.TempDir(), "stage"), f.bundle("1.1.0", time.Now(), map[string]string{"charts/a.tgz": "a"})); err != nil {
		t.Fatalf("a key in date at the floor must import: %v", err)
	}
}
