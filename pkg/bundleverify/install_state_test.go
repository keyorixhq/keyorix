package bundleverify

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain sandboxes every test in this package against a throwaway
// KEYORIX_BUNDLE_STATE_DIR, so running `go test ./internal/bundle/...` never reads or
// writes the real developer/CI-runner home directory's ~/.keyorix/bundle-installs — the
// production default (externalStateBaseDir) deliberately resolves there when no override
// is set, which is correct in production but not something a test run should touch.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "keyorix-bundle-state-test-*")
	if err != nil {
		os.Exit(1)
	}
	if err := os.Setenv(installStateDirEnvOverride, dir); err != nil {
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// resignForRegistry builds + signs a NEW bundle with a freshly generated key, trusted in the
// EXISTING reg under a new key-id derived from keyID ("<keyID>-r<n>": the registry refuses a
// key-id it already trusts, so a key cannot be swapped under the old one). This lets a test
// build a second, differently-versioned bundle that still verifies against the same registry
// object passed to an earlier Extract call, without needing to keep the original signing
// key around (signedBundle doesn't return one reusable across calls with a shared registry).
func resignForRegistry(t *testing.T, reg *trust.KeyRegistry, files map[string]string, version, keyID, minFrom string) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	keyID = fmt.Sprintf("%s-r%d", keyID, len(reg.KeyIDs(trust.PurposeUpdate)))
	dir := srcDirWith(t, files)
	m, err := BuildManifest(dir, version, keyID, minFrom, time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	sig, err := Sign(m, priv)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, WriteBundle(&buf, dir, m, sig))
	require.NoError(t, reg.Add(trust.PurposeUpdate, keyID, pub))
	return buf.Bytes()
}

// TestExtract_WholeDestDirWipe_ResetsGateWithoutExternalState is the RED case: with the
// external install-state record disabled (nothing to compare against, i.e. the world
// before this fix), deleting the ENTIRE destDir after a successful import is treated as an
// unremarkable first install, and a subsequent downgrade sails through with no error. This
// pins the pre-fix gap for the specific code path that no longer has it once
// KEYORIX_BUNDLE_STATE_DIR resolves to somewhere real (see the GREEN test below).
func TestExtract_WholeDestDirWipe_ResetsGateWithoutExternalState(t *testing.T) {
	t.Setenv(installStateDirEnvOverride, installStateDisabledValue) // disable the external record for this test only
	dest := t.TempDir()

	raw1, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v2.0.0", "k-wipe", "")
	_, err := Extract(bytes.NewReader(raw1), reg, dest, "")
	require.NoError(t, err)

	// Simulate an import-capable adversary (or a confused operator) wiping the whole
	// destination, not just the marker file.
	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.MkdirAll(dest, 0o750))

	raw0 := resignForRegistry(t, reg, map[string]string{"a.bin": "x"}, "v1.0.0", "k-wipe", "")
	_, err = Extract(bytes.NewReader(raw0), reg, dest, "")
	assert.NoError(t, err, "documents the pre-fix gap: with no external record, a wiped destDir "+
		"looks like a genuine first install and the downgrade to v1.0.0 is silently allowed")
}

// TestExtract_WholeDestDirWipe_RefusedByExternalState is the GREEN case: with the external
// install-state record resolvable (the default posture once KEYORIX_BUNDLE_STATE_DIR — or
// $HOME/.keyorix in production — is set, as TestMain arranges for this whole package),
// wiping the entire destDir no longer resets the gate silently: Extract refuses with
// ErrInstallStateReset instead of treating the wipe as a first install.
func TestExtract_WholeDestDirWipe_RefusedByExternalState(t *testing.T) {
	dest := t.TempDir()

	raw1, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v2.0.0", "k-wipe2", "")
	_, err := Extract(bytes.NewReader(raw1), reg, dest, "")
	require.NoError(t, err)

	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.MkdirAll(dest, 0o750))

	raw0 := resignForRegistry(t, reg, map[string]string{"a.bin": "x"}, "v1.0.0", "k-wipe2", "")
	_, err = Extract(bytes.NewReader(raw0), reg, dest, "")
	require.Error(t, err, "a wiped destDir must not be silently treated as a first install when an "+
		"external install-state record still remembers v2.0.0 was installed here")
	assert.True(t, errors.Is(err, ErrInstallStateReset), "got: %v", err)

	// A refused import must not write anything to dest (fail closed before any component
	// write, exactly like every other Extract refusal) — dest was wiped by the test setup
	// above and must stay that way, not partially re-populated by the refused attempt.
	_, statErr := os.Stat(filepath.Join(dest, "a.bin"))
	assert.True(t, os.IsNotExist(statErr), "a refused import must not stage any component; got stat err: %v", statErr)
}

// TestExtract_WholeDestDirWipe_AcknowledgedResetStillEnforcesDowngrade verifies that
// acknowledging the reset does NOT disable the no-downgrade check itself — it only resolves
// which record to trust. Since the internal marker was wiped along with the rest of
// destDir, the reconciled state is "no anchor" (a genuine first install), so an
// operator-supplied --installed-version (or its absence) governs exactly as it would for
// any other first install, and the check resumes enforcing on the very next import.
func TestExtract_WholeDestDirWipe_AcknowledgedResetStillEnforcesDowngrade(t *testing.T) {
	dest := t.TempDir()

	raw1, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v2.0.0", "k-wipe3", "")
	_, err := Extract(bytes.NewReader(raw1), reg, dest, "")
	require.NoError(t, err)

	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.MkdirAll(dest, 0o750))

	raw0 := resignForRegistry(t, reg, map[string]string{"a.bin": "x"}, "v1.0.0", "k-wipe3", "")

	// Acknowledging the reset without an --installed-version to anchor against still lets
	// the (older, but now-unanchored) bundle stage — matching first-install semantics
	// exactly (this is why the CLI layer additionally requires --installed-version or
	// --force on a true first install; the library call alone does not).
	m, err := ExtractAllowingStateReset(bytes.NewReader(raw0), reg, dest, "", true)
	require.NoError(t, err)
	assert.Equal(t, "v1.0.0", m.Version)

	// A second, later import of an even older version, now anchored by the record
	// ExtractAllowingStateReset just wrote, must still be caught as a downgrade.
	rawOlder := resignForRegistry(t, reg, map[string]string{"a.bin": "x"}, "v0.9.0", "k-wipe3", "")
	_, err = Extract(bytes.NewReader(rawOlder), reg, dest, "")
	require.Error(t, err, "the no-downgrade check must resume enforcing normally after an acknowledged reset")
	assert.True(t, errors.Is(err, ErrNotUpgrade), "got: %v", err)
}

// TestExtract_MarkerEditedInPlace_RefusedByExternalState covers the OTHER gap the external
// record closes, beyond outright destDir deletion: editing the marker file's CONTENT to
// claim an older installed version (the marker still exists, so #111's "content but no
// marker" check never fires) is also caught, because the internal and external records now
// disagree.
func TestExtract_MarkerEditedInPlace_RefusedByExternalState(t *testing.T) {
	dest := t.TempDir()

	raw2, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v2.0.0", "k-edit", "")
	_, err := Extract(bytes.NewReader(raw2), reg, dest, "")
	require.NoError(t, err)

	// Edit the marker in place to claim an older installed version, without touching
	// anything else (no deletion at all — the #111 "content but no marker" check cannot
	// see this, because the marker is still present).
	require.NoError(t, os.WriteFile(filepath.Join(dest, installedVersionMarker), []byte("v1.0.0\n"), 0o600))

	rawRepeat := resignForRegistry(t, reg, map[string]string{"a.bin": "x"}, "v1.5.0", "k-edit", "")
	_, err = Extract(bytes.NewReader(rawRepeat), reg, dest, "")
	require.Error(t, err, "an in-place-edited marker claiming v1.0.0 must not let v1.5.0 verify as an upgrade")
	assert.True(t, errors.Is(err, ErrInstallStateReset), "got: %v", err)
}

// TestPersistedInstalledVersionAllowingReset_Cov exercises the CLI-facing entry point
// directly (mirroring the existing PersistedInstalledVersion coverage in
// bundle_coverage_test.go), across the reset/no-reset combinations.
func TestPersistedInstalledVersionAllowingReset_Cov(t *testing.T) {
	dest := t.TempDir()
	raw, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v3.0.0", "k-parv", "")
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.NoError(t, err)

	version, ok, err := PersistedInstalledVersionAllowingReset(dest, false)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "v3.0.0", version)

	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.MkdirAll(dest, 0o750))

	_, ok, err = PersistedInstalledVersionAllowingReset(dest, false)
	assert.False(t, ok)
	assert.True(t, errors.Is(err, ErrInstallStateReset), "got: %v", err)

	_, ok, err = PersistedInstalledVersionAllowingReset(dest, true)
	assert.False(t, ok)
	assert.NoError(t, err, "acknowledging the reset must clear the refusal and read back as a first install")
}

// TestReconcileInstallState_BackfillsExistingInternalMarker verifies the "internal present,
// external absent" case is NOT suspicious: an install performed before external tracking
// existed (or targeting a destDir whose external directory only just became resolvable)
// must not be refused, and a following import backfills the external record.
func TestReconcileInstallState_BackfillsExistingInternalMarker(t *testing.T) {
	dest := t.TempDir()

	// Write the internal marker directly, bypassing Extract entirely, to simulate a
	// pre-existing install that predates this feature (no external record was ever
	// written for it).
	require.NoError(t, os.WriteFile(filepath.Join(dest, installedVersionMarker), []byte("v4.0.0\n"), 0o600))

	version, ok, err := PersistedInstalledVersion(dest)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "v4.0.0", version)

	// A subsequent import must both succeed and backfill the external record — verified by
	// checking that a wipe-then-reimport-older-version is now caught (which would not
	// happen if the external record was never written).
	// The import also needs the previous import's signed manifest record (F-15); write one for
	// v4.0.0 signed by the same key, again bypassing Extract so no external record appears.
	priv := fixedTestKey()
	writeTestManifestRecord(t, dest, priv, "v4.0.0", "k-backfill")
	raw, reg := signedBundleWithKey(t, priv, map[string]string{"a.bin": "x"}, "v4.1.0", "k-backfill", "")
	_, err = Extract(bytes.NewReader(raw), reg, dest, "v4.0.0")
	require.NoError(t, err)

	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.MkdirAll(dest, 0o750))

	rawOld := resignForRegistry(t, reg, map[string]string{"a.bin": "x"}, "v1.0.0", "k-backfill", "")
	_, err = Extract(bytes.NewReader(rawOld), reg, dest, "")
	require.Error(t, err, "the backfilled external record must now catch a post-wipe downgrade")
	assert.True(t, errors.Is(err, ErrInstallStateReset), "got: %v", err)
}

// TestWriteFileNoFollow_OverwriteFixesMode closes the durability/mode regression the
// coordinator flagged on #2076: writeFileNoFollow's OpenFile perm argument only applies to a
// NEWLY created file (O_CREATE) -- overwriting a pre-existing file left at a looser mode left
// that mode untouched, unlike internal/securefiles.SecureWriteFileSync (which this package
// intentionally stopped importing, see the "minimal local file-safety helpers" comment above
// writeFileNoFollow) whose Chmod+Sync this fix restores.
func TestWriteFileNoFollow_OverwriteFixesMode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "marker")
	require.NoError(t, os.WriteFile(p, []byte("old-longer-content"), 0o644))

	require.NoError(t, writeFileNoFollow(dir, "marker", []byte("new"), 0o600))

	got, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))

	fi, err := os.Stat(p)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), "mode must be fixed to 0600 on overwrite, not just on create")
}

// TestPersistedInstalledVersion_SymlinkedDestDirRefused closes the gap the coordinator flagged
// on #2076: readFileNoFollow's O_NOFOLLOW only guards the final path component (the marker
// filename), so a destDir that is ITSELF a pre-planted symlink to an attacker-controlled
// directory was previously followed transparently by readInstalledVersion before this fix
// added a verifyNoSymlink(destDir, destDir) check ahead of the read. Without the fix, this
// would read (and a subsequent Extract would trust) whatever install-state marker sits at the
// symlink's target rather than refusing outright.
func TestPersistedInstalledVersion_SymlinkedDestDirRefused(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, installedVersionMarker), []byte("v9.9.9\n"), 0o600))

	destDir := filepath.Join(parent, "dest")
	require.NoError(t, os.Symlink(outside, destDir))

	_, _, err := PersistedInstalledVersion(destDir)
	require.Error(t, err, "a destDir that is itself a symlink must be refused, not followed")
}

// TestVerifyNoSymlink_SymlinkedIntermediateDirectoryRefused exercises the shared walkNoSymlink
// logic behind verifyNoSymlink (the read-only sibling mkdirAllNoSymlink gained for this fix)
// with a genuinely nested, multi-component path: an intermediate directory BETWEEN root and
// the target -- not the target itself -- replaced by a symlink. This is the literal scenario
// the coordinator's review asked to be covered ("add one test with a symlinked intermediate
// directory"); today's real call sites (readInstalledVersion, readExternalInstallState) always
// pass root==dir, so they can only ever catch the LEAF being a symlink (see
// TestPersistedInstalledVersion_SymlinkedDestDirRefused above) -- this proves the shared walk
// itself has full parity with mkdirAllNoSymlink's proven multi-component protection
// (TestExtract_S25_MkdirFailsDueToSymlinkInSubdir) for any future root!=dir read caller, and
// that unlike mkdirAllNoSymlink it never creates anything as a side effect of the check.
func TestVerifyNoSymlink_SymlinkedIntermediateDirectoryRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "sub")))
	target := filepath.Join(root, "sub", "deeper")

	err := verifyNoSymlink(root, target)
	require.Error(t, err, "must refuse to walk through a symlinked intermediate directory")

	entries, rerr := os.ReadDir(outside)
	require.NoError(t, rerr)
	assert.Empty(t, entries, "verifyNoSymlink is read-only and must not create anything, including through the planted symlink")
}

// cleanAccountEnv points the external install-state record at the default
// $HOME/.keyorix/bundle-installs of an EMPTY home, the situation of the first
// `bundle import` on a fresh account (issue #4892).
func cleanAccountEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv(installStateDirEnvOverride, "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", home)
	return home
}

// TestExtract_CleanAccount_CreatesInstallStateParentChain: on an empty HOME the record's
// parent (~/.keyorix) does not exist; the import must create the whole chain (0700) instead
// of failing after the components are already staged.
func TestExtract_CleanAccount_CreatesInstallStateParentChain(t *testing.T) {
	home := cleanAccountEnv(t)
	dest := t.TempDir()

	raw, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v1.0.0", "k-clean", "")
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.NoError(t, err, "first import on a clean account must not fail on a missing ~/.keyorix")

	for _, d := range []string{filepath.Join(home, ".keyorix"), filepath.Join(home, ".keyorix", "bundle-installs")} {
		fi, statErr := os.Lstat(d)
		require.NoError(t, statErr)
		assert.True(t, fi.IsDir(), d)
		assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm(), d)
	}
	entries, rerr := os.ReadDir(filepath.Join(home, ".keyorix", "bundle-installs"))
	require.NoError(t, rerr)
	assert.Len(t, entries, 1, "the install-state record was written")
}

// TestExtract_CleanAccount_SymlinkedParentStillRefused: the parent chain is created without
// following symlinks, so a planted ~/.keyorix -> elsewhere is refused and nothing is
// written through it.
func TestExtract_CleanAccount_SymlinkedParentStillRefused(t *testing.T) {
	home := cleanAccountEnv(t)
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(home, ".keyorix")))
	dest := t.TempDir()

	raw, reg, _ := signedBundle(t, map[string]string{"a.bin": "x"}, "v1.0.0", "k-clean-sym", "")
	_, err := Extract(bytes.NewReader(raw), reg, dest, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")

	entries, rerr := os.ReadDir(outside)
	require.NoError(t, rerr)
	assert.Empty(t, entries, "nothing may be created through the planted symlink")
}
