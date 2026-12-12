package bundleverify

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// ReleaseAgeWarnAfter is the bundle age (now minus the signed released_at) above which
// `keyorix bundle verify` and `import` print a warning. 180 days is about two release
// cycles behind: a host whose newest bundle is that old has probably stopped receiving
// updates (a frozen channel), which an operator should notice. It is a warning, not a
// refusal: an air-gapped site may legitimately run an old release.
const ReleaseAgeWarnAfter = 180 * 24 * time.Hour

// ImportOptions configures Import.
type ImportOptions struct {
	// InstalledVersion is the operator-supplied installed version (--installed-version); the
	// persisted marker at destDir takes priority when one exists.
	InstalledVersion string
	// AcknowledgeReset accepts that destDir's install state was intentionally reset (see
	// ErrInstallStateReset). It never disables the replay floor.
	AcknowledgeReset bool
	// ReplayFloor is the oldest bundle version the import accepts, normally the version of
	// the running binary. Empty means no floor (the caller must say so to the operator).
	ReplayFloor string
	// AllowBelowReplayFloor imports a bundle older than ReplayFloor anyway. It is the only
	// way past the floor; ImportResult.ReplayFloorOverridden reports that it was used.
	AllowBelowReplayFloor bool
}

// ImportResult reports what Import did besides staging the manifest's components.
type ImportResult struct {
	// Manifest is the imported manifest; nil when Import returns ErrAfterCommit.
	Manifest *Manifest
	// ReplayFloorOverridden is true when the bundle was older than ImportOptions.ReplayFloor
	// and AllowBelowReplayFloor let it through.
	ReplayFloorOverridden bool
	// BundleVersion is the bundle's version, set as soon as it is known, so it is there for
	// the override report even when Import returns ErrAfterCommit with a nil Manifest.
	BundleVersion string
	// StaleRemoved lists files the previous import's manifest pinned, the new one does not,
	// that were removed from destDir.
	StaleRemoved []string
	// StaleKept lists such files that were left in place, each with the reason: the path is
	// no longer a regular file, cannot be resolved inside destDir, is the same file as a
	// component of this release, or could not be removed.
	StaleKept []string
}

// Import verifies a bundle and stages it under destDir exactly as ExtractAllowingStateReset,
// and additionally enforces the replay floor (ImportOptions.ReplayFloor) before anything is
// written. Like every extract it removes the files a previous import staged that the new
// manifest no longer lists, and refuses when that import's signed manifest record cannot be
// verified.
func Import(r io.Reader, reg *trust.KeyRegistry, destDir string, o ImportOptions) (*ImportResult, error) {
	res := &ImportResult{}
	m, err := process(r, reg, &extractOpts{
		destDir:           destDir,
		installedVersion:  o.InstalledVersion,
		resetAcknowledged: o.AcknowledgeReset,
		replayFloor:       strings.TrimSpace(o.ReplayFloor),
		allowBelowFloor:   o.AllowBelowReplayFloor,
		result:            res,
	})
	if err != nil {
		if errors.Is(err, ErrAfterCommit) {
			// The components are in place: hand back what was done (the override, the
			// stale files handled) so the caller can still report it.
			return res, err
		}
		return nil, err
	}
	res.Manifest = m
	return res, nil
}

// BelowReplayFloor reports whether the bundle's version orders below floor (SemVer
// precedence, so v0.98.0-rc.1 is below v0.98.0). An empty floor never refuses; a floor that
// does not parse is an error, so a misconfigured floor fails closed.
func (m *Manifest) BelowReplayFloor(floor string) (bool, error) {
	floor = strings.TrimSpace(floor)
	if floor == "" {
		return false, nil
	}
	if _, err := parseVersion(floor); err != nil {
		return false, fmt.Errorf("bundle: replay floor %q: %w", floor, err)
	}
	cmp, err := compareVersions(m.Version, floor)
	if err != nil {
		return false, err
	}
	return cmp < 0, nil
}

// ValidVersion reports whether v is a release version this package can order (it parses
// as SemVer, with or without a leading "v"). A caller uses it to decide whether its own
// build version can serve as a replay floor: an unstamped "dev" build cannot.
func ValidVersion(v string) bool {
	_, err := parseVersion(strings.TrimSpace(v))
	return err == nil
}

// Age returns how long ago the bundle was released according to its signed released_at.
// known is false when the manifest carries no release time. A negative age means
// released_at is in the future of now (usually a wrong clock on this host).
func (m *Manifest) Age(now time.Time) (age time.Duration, known bool) {
	if m.ReleasedAt.IsZero() {
		return 0, false
	}
	return now.Sub(m.ReleasedAt), true
}

// manifestRecordName is the file in destDir holding the exact signed manifest bytes and
// signature of the last successful import, so the next import can verify which files that
// import staged before removing the ones no longer listed. Component paths starting with
// this name are reserved (cleanComponentPath), which also covers the temp file below.
const manifestRecordName = ".keyorix-manifest.signed"

// manifestRecord is the on-disk shape of manifestRecordName.
type manifestRecord struct {
	Manifest  string `json:"manifest"`  // base64 of the exact signed manifest.json bytes
	Signature string `json:"signature"` // base64 of manifest.sig
}

// writeManifestRecord persists the signed manifest of the import that just committed. It is
// written to a fresh temp file (O_EXCL, so a file or link planted at a predictable name is
// never written through) and renamed, so a crash leaves either the old or the new record.
func writeManifestRecord(destDir string, manifestBytes, sig []byte) error {
	b, err := json.Marshal(&manifestRecord{
		Manifest:  base64.StdEncoding.EncodeToString(manifestBytes),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(destDir, manifestRecordName+".tmp-*")
	if err != nil {
		return fmt.Errorf("bundle: write manifest record: %w", err)
	}
	_, werr := tmp.Write(b)
	if serr := tmp.Sync(); werr == nil {
		werr = serr
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(destDir, manifestRecordName))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("bundle: write manifest record: %w", werr)
	}
	return nil
}

// loadPreviousManifest returns the verified manifest of the import recorded at destDir, or
// nil when there is none to clean up after: verify-only mode, or no installed-version marker
// in destDir (a first import, or a destination emptied under an acknowledged reset). With a
// marker present the record must exist, carry a valid signature from a trusted update key,
// list only clean component paths and name the marker's version; anything else is
// ErrPreviousManifest. One exception: a record naming another version whose bytes are exactly
// incoming (the manifest being imported) is the trace of this same import interrupted between
// the record and the marker; its cleanup already ran, so nil is returned and the import ends.
func loadPreviousManifest(opts *extractOpts, reg *trust.KeyRegistry, incoming []byte) (*Manifest, error) {
	if opts == nil {
		return nil, nil
	}
	marker, ok, err := readInstalledVersion(opts.destDir)
	if err != nil || !ok {
		return nil, err
	}
	b, err := readFileNoFollow(opts.destDir, manifestRecordName)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %q records an import of %s but has no %s (staged by an older CLI, or removed); "+
				"import into a new, empty --dest instead",
				ErrPreviousManifest, opts.destDir, marker, manifestRecordName)
		}
		return nil, fmt.Errorf("%w: %w", ErrPreviousManifest, err)
	}
	var rec manifestRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("%w: parse %s: %w", ErrPreviousManifest, manifestRecordName, err)
	}
	manifestBytes, err := base64.StdEncoding.DecodeString(rec.Manifest)
	if err != nil {
		return nil, fmt.Errorf("%w: decode manifest: %w", ErrPreviousManifest, err)
	}
	sig, err := base64.StdEncoding.DecodeString(rec.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: decode signature: %w", ErrPreviousManifest, err)
	}
	var prev Manifest
	if err := json.Unmarshal(manifestBytes, &prev); err != nil {
		return nil, fmt.Errorf("%w: parse manifest: %w", ErrPreviousManifest, err)
	}
	if err := reg.Verify(trust.PurposeUpdate, prev.KeyID, manifestBytes, sig); err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrPreviousManifest, err)
	}
	for _, c := range prev.Components {
		if clean, err := cleanComponentPath(c.Path); err != nil || clean != c.Path {
			return nil, fmt.Errorf("%w: record lists an unusable component path %q", ErrPreviousManifest, c.Path)
		}
	}
	if strings.TrimSpace(prev.Version) != marker {
		if bytes.Equal(manifestBytes, incoming) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: record names %s but the installed-version marker says %s (an interrupted import or a manual edit); "+
			"if an import of %s was interrupted, re-run that import to finish it, otherwise import into a new, empty --dest",
			ErrPreviousManifest, prev.Version, marker, prev.Version)
	}
	return &prev, nil
}

// removeStaleFiles deletes, under destDir, every file the previous manifest pinned that next
// does not. All file operations go through an os.Root on destDir, so no path, symlinked parent
// or directory swapped mid-way can reach outside it, and it touches nothing the previous
// manifest did not list. Only a regular file is removed. A path that is now a directory or a
// symlink, sits under a parent that cannot be resolved inside destDir, is the same file as a
// component of next (a case- or normalisation-insensitive filesystem: README.md vs readme.md),
// or cannot be removed is kept and reported, never an error, so cleanup cannot wedge a
// committed import. A path already gone is skipped. Parent directories are left in place, even
// when empty. Results are sorted.
func removeStaleFiles(destDir string, previous, next *Manifest) (removed, kept []string, err error) {
	if previous == nil {
		return nil, nil, nil
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle: remove stale files: %w", err)
	}
	defer func() { _ = root.Close() }()

	keep := next.byPath()
	var installed []os.FileInfo
	for _, c := range next.Components {
		if fi, err := root.Lstat(c.Path); err == nil {
			installed = append(installed, fi)
		}
	}
	keepWhy := func(p, why string) { kept = append(kept, fmt.Sprintf("%s (%s)", p, why)) }
	for _, c := range previous.Components {
		if _, still := keep[c.Path]; still {
			continue
		}
		if p, ok := symlinkedParent(root, c.Path); ok {
			keepWhy(c.Path, "parent "+p+" is not a real directory")
			continue
		}
		fi, err := root.Lstat(c.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			keepWhy(c.Path, "cannot be checked inside the destination: "+err.Error())
			continue
		case !fi.Mode().IsRegular():
			keepWhy(c.Path, "not a regular file: "+fi.Mode().Type().String())
			continue
		}
		if slices.ContainsFunc(installed, func(n os.FileInfo) bool { return os.SameFile(fi, n) }) {
			keepWhy(c.Path, "same file as a component of this release")
			continue
		}
		if err := root.Remove(c.Path); err != nil {
			keepWhy(c.Path, "remove failed: "+err.Error())
			continue
		}
		removed = append(removed, c.Path)
	}
	sort.Strings(removed)
	sort.Strings(kept)
	return removed, kept, nil
}

// symlinkedParent reports the first parent directory of p (a clean, slash-separated path
// inside root) that is a symlink or anything else but a directory. os.Root refuses links that
// leave root but follows those that stay inside it, so this keeps removal on the paths the
// previous manifest actually named.
func symlinkedParent(root *os.Root, p string) (string, bool) {
	dir := path.Dir(p)
	if dir == "." {
		return "", false
	}
	parts := strings.Split(dir, "/")
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		fi, err := root.Lstat(prefix)
		if errors.Is(err, fs.ErrNotExist) {
			return "", false
		}
		if err != nil || !fi.IsDir() {
			return prefix, true
		}
	}
	return "", false
}

// tarEntryKind names a tar type flag for ErrNonRegularEntry messages.
func tarEntryKind(flag byte) string {
	switch flag {
	case tar.TypeDir:
		return "directory"
	case tar.TypeSymlink:
		return "symlink"
	case tar.TypeLink:
		return "hardlink"
	case tar.TypeChar:
		return "character device"
	case tar.TypeBlock:
		return "block device"
	case tar.TypeFifo:
		return "FIFO"
	case tar.TypeXGlobalHeader:
		return "global PAX header"
	default:
		return fmt.Sprintf("type %q", flag)
	}
}
