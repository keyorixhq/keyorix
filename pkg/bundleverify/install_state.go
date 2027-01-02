package bundleverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrInstallStateReset means the external install-state record (see
// readExternalInstallState below) remembers a previously-installed version for this
// destDir, but destDir itself shows no trace of one — the same signature
// readInstalledVersion's own fix already catches for a marker-only deletion, except here
// the ENTIRE destDir (marker included) was removed.
//
// This external record is a second copy of the installed version, written to a fixed
// location outside destDir (see externalStateBaseDir) every time Extract/
// ExtractAllowingStateReset succeeds. An actor who can rm -rf destDir cannot, by that
// action alone, also erase this external record — deleting destDir no longer resets the
// gate to "first install" with zero signal; it now produces a detectable mismatch that has
// to be explicitly resolved (see ExtractAllowingStateReset).
var ErrInstallStateReset = errors.New("bundle: external install-state record exists for this destination, but destDir shows no trace of a prior install")

// installStateDirEnvOverride lets an operator (or a test) pin the external install-state
// directory explicitly, taking priority over the XDG/home-directory defaults below.
const installStateDirEnvOverride = "KEYORIX_BUNDLE_STATE_DIR"

// installStateDisabledValue is a distinguished installStateDirEnvOverride value that
// explicitly opts out of external install-state tracking, degrading to the internal-marker-
// only protection that existed before this record (documented, not silent).
const installStateDisabledValue = "-"

// externalStateBaseDir resolves the directory external install-state records are kept in:
// an explicit override, then XDG_CONFIG_HOME, then $HOME/.keyorix, then "" (unresolvable).
// It deliberately never falls back to a shared/world-writable temp directory.
func externalStateBaseDir() string {
	if v := strings.TrimSpace(os.Getenv(installStateDirEnvOverride)); v != "" {
		if v == installStateDisabledValue {
			return ""
		}
		return filepath.Join(v, "bundle-installs")
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "keyorix", "bundle-installs")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".keyorix", "bundle-installs")
	}
	return ""
}

// externalStateRecord is the on-disk shape of one external install-state record.
//
// RecordSHA256, KeyID and ImportedAt pin the signed manifest record (manifestRecordName in
// destDir) of the import that wrote this record, as it was when that import committed: the
// hex SHA-256 of the record file, the key-id that verified it then, and the commit time
// (RFC 3339, UTC). They let the next import accept that record after its key was rotated out
// or passed its validity end (see previousFromInstallState). An older CLI wrote none of them.
//
// ReleaseFloor (RFC 3339, UTC) is the latest signed released_at of any import committed into
// destDir while this record was kept: it only rises, also across an acknowledged reset and an
// --allow-older-bundle import (see nextReleaseFloor). It is the copy of the licence time floor
// that a user who can write destDir cannot lower by swapping in an older, validly signed
// manifest record (RecordedReleaseFloor, BUNDLE-DEST-ROLLBACK-1). An older CLI wrote none; the
// first import by a newer CLI writes it.
type externalStateRecord struct {
	DestDir      string `json:"dest_dir"`
	Version      string `json:"version"`
	RecordSHA256 string `json:"manifest_record_sha256,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	ImportedAt   string `json:"imported_at,omitempty"`
	ReleaseFloor string `json:"release_floor,omitempty"`
}

// externalStatePath returns the path the external install-state record for destDir would
// live at, or "" if no external base directory is resolvable. It is keyed by the SHA-256
// of destDir's absolute, cleaned form so distinct destinations never collide and the
// record's filename never embeds a raw filesystem path.
func externalStatePath(destDir string) (string, error) {
	base := externalStateBaseDir()
	if base == "" {
		return "", nil
	}
	abs, err := filepath.Abs(destDir)
	if err != nil {
		return "", fmt.Errorf("bundle: resolve destination for install-state key: %w", err)
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return filepath.Join(base, hex.EncodeToString(sum[:])+".json"), nil
}

// readExternalInstallState reads the external install-state record for destDir. ok is
// false when no external directory is resolvable, or none exists yet for this destDir. A
// present-but-corrupt/unreadable record fails closed, the same posture readInstalledVersion
// already takes for the internal marker.
func readExternalInstallState(destDir string) (version string, ok bool, err error) {
	rec, _, ok, err := readExternalInstallRecord(destDir)
	if err != nil || !ok {
		return "", false, err
	}
	return rec.Version, true, nil
}

// readExternalInstallRecord is readExternalInstallState returning the whole record (Version
// trimmed) and its path; path is "" when no external directory is resolvable.
func readExternalInstallRecord(destDir string) (rec externalStateRecord, path string, ok bool, err error) {
	path, err = externalStatePath(destDir)
	if err != nil || path == "" {
		return rec, "", false, err
	}
	base, name := filepath.Dir(path), filepath.Base(path)
	if fi, statErr := os.Stat(base); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return rec, path, false, nil
		}
		return rec, path, false, fmt.Errorf("bundle: check external install-state directory: %w", statErr)
	} else if !fi.IsDir() {
		return rec, path, false, fmt.Errorf("bundle: external install-state path %q exists and is not a directory", base)
	}
	if err := verifyNoSymlink(filepath.Dir(base), base); err != nil {
		return rec, path, false, err
	}
	b, err := readFileNoFollow(base, name)
	if err != nil {
		if os.IsNotExist(err) {
			return rec, path, false, nil
		}
		return rec, path, false, fmt.Errorf("bundle: read external install-state record: %w", err)
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, path, false, fmt.Errorf("bundle: parse external install-state record %q: %w", path, err)
	}
	rec.Version = strings.TrimSpace(rec.Version)
	if rec.Version == "" {
		return rec, path, false, fmt.Errorf("bundle: external install-state record %q has no version", path)
	}
	return rec, path, true, nil
}

// mkdirStateDirNoSymlink creates the external install-state directory base and its parent
// (for example ~/.keyorix and ~/.keyorix/bundle-installs on a clean account), mode 0700.
// Ancestors above the parent are created if missing (a custom KEYORIX_BUNDLE_STATE_DIR may be
// several levels deep) and are the operator's own configured path. The parent and base are
// Lstat-checked one by one and refused when either is a symlink or not a directory, so the
// record can never be written through a planted link. mkdirAllNoSymlink(base, base) cannot do
// this: it only creates the final component and never looks at the parent.
func mkdirStateDirNoSymlink(base string) error {
	parent := filepath.Dir(base)
	if err := os.MkdirAll(filepath.Dir(parent), 0o700); err != nil {
		return fmt.Errorf("bundle: mkdir %q: %w", filepath.Dir(parent), err)
	}
	for _, dir := range []string{parent, base} {
		fi, err := os.Lstat(dir)
		switch {
		case err == nil:
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("bundle: refusing to follow pre-existing symlink at %q", dir)
			}
			if !fi.IsDir() {
				return fmt.Errorf("bundle: %q exists and is not a directory", dir)
			}
		case os.IsNotExist(err):
			if mkErr := os.Mkdir(dir, 0o700); mkErr != nil {
				return fmt.Errorf("bundle: mkdir %q: %w", dir, mkErr)
			}
		default:
			return fmt.Errorf("bundle: stat %q: %w", dir, err)
		}
	}
	return nil
}

// writeExternalInstallState persists version as the external install-state record for
// destDir. A non-resolvable external directory (externalStateBaseDir returning "") is not
// an error — the write is silently skipped, and protection degrades to the internal marker
// alone, exactly as it existed before this record was introduced.
func writeExternalInstallState(destDir, version string) error {
	return writeExternalInstallRecord(destDir, externalStateRecord{Version: version})
}

// writeExternalInstallRecord is writeExternalInstallState with the pin of the manifest record
// (RecordSHA256, KeyID, ImportedAt); DestDir is set here.
func writeExternalInstallRecord(destDir string, rec externalStateRecord) error {
	path, err := externalStatePath(destDir)
	if err != nil {
		return err
	}
	if path == "" {
		return nil
	}
	base, name := filepath.Dir(path), filepath.Base(path)
	if err := mkdirStateDirNoSymlink(base); err != nil {
		return fmt.Errorf("bundle: create external install-state directory: %w", err)
	}
	abs, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("bundle: resolve destination for install-state record: %w", err)
	}
	rec.DestDir = filepath.Clean(abs)
	b, err := json.Marshal(&rec)
	if err != nil {
		return err
	}
	if err := writeFileNoFollow(base, name, b, 0o600); err != nil {
		return fmt.Errorf("bundle: write external install-state record: %w", err)
	}
	return nil
}

// reconcileInstallState is the single point where the internal marker (readInstalledVersion,
// living inside destDir) and the external install-state record (readExternalInstallState,
// living outside it) are compared. See install_state_test.go / bundleverify_test.go for the
// full case matrix (both present+agreeing, internal-only, external-only, disagreeing).
func reconcileInstallState(destDir string, acknowledgeReset bool) (version string, ok bool, err error) {
	intVersion, intOk, err := readInstalledVersion(destDir)
	if err != nil {
		return "", false, err
	}
	extVersion, extOk, err := readExternalInstallState(destDir)
	if err != nil {
		return "", false, err
	}

	switch {
	case intOk && extOk:
		if intVersion == extVersion {
			return intVersion, true, nil
		}
		if acknowledgeReset {
			return intVersion, true, nil
		}
		return "", false, fmt.Errorf(
			"%w: destination marker at %q records %q but the external install-state record says %q — "+
				"one of the two disagrees with the other (possible tampering, or a partially-applied "+
				"manual fix); if this destination's install state was intentionally reset, re-run with "+
				"the reset explicitly acknowledged",
			ErrInstallStateReset, destDir, intVersion, extVersion)
	case intOk && !extOk:
		return intVersion, true, nil
	case !intOk && extOk:
		if acknowledgeReset {
			return "", false, nil
		}
		return "", false, fmt.Errorf(
			"%w: external install-state record says %q was previously imported into %q, but the "+
				"destination itself shows no trace of it — this is exactly what deleting the whole "+
				"destination (instead of just its marker file) would produce; if this destination's "+
				"install state was intentionally reset (e.g. deliberately cleared for a fresh start), "+
				"re-run with the reset explicitly acknowledged, otherwise treat this as a possible "+
				"downgrade attempt and investigate before proceeding",
			ErrInstallStateReset, extVersion, destDir)
	default:
		return "", false, nil
	}
}

// nextReleaseFloor is the ReleaseFloor the import of a manifest released at released writes for
// destDir: the later of released and the ReleaseFloor already recorded there. An absent,
// unreadable or unparsable previous record contributes nothing (the import that reads it has
// already been through reconcileInstallState, which fails closed on a corrupt record). "" when
// neither is known (a manifest without released_at on a destination with no floor yet).
func nextReleaseFloor(destDir string, released time.Time) string {
	floor := released.UTC()
	if prev, ok := RecordedReleaseFloor(destDir); ok && prev.After(floor) {
		floor = prev
	}
	if floor.IsZero() {
		return ""
	}
	return floor.Format(time.RFC3339)
}
