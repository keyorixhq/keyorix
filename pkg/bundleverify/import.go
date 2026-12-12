package bundleverify

import (
	"fmt"
	"io"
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
	Manifest *Manifest
	// ReplayFloorOverridden is true when the bundle was older than ImportOptions.ReplayFloor
	// and AllowBelowReplayFloor let it through.
	ReplayFloorOverridden bool
}

// Import verifies a bundle and stages it under destDir exactly as ExtractAllowingStateReset,
// and additionally enforces the replay floor (ImportOptions.ReplayFloor) before anything is
// written.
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
