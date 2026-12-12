// Package auditanchor is the file implementation of
// ports.AuditAnchorPublisher (ADR-127 §5.1-§5.3, Amendment 1): the directory
// of audit.anchor_publication.dir. It only adapts between the core port and
// internal/auditverify, which owns the file format and the exclusive write
// (anchor_publish.go) and the reader (anchor_dir.go); internal/core cannot
// import internal/auditverify and the reverse is forbidden too
// (INV-AUDITVERIFY-01), so the adapter is its own package.
package auditanchor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/mountguard"
	"github.com/keyorixhq/keyorix/internal/notary"
)

// Dir is one anchor directory.
type Dir struct {
	path string
}

var _ ports.AuditAnchorPublisher = (*Dir)(nil)

// New returns the anchor directory at path. It does not touch the file
// system: CheckAtStart does, at boot.
func New(path string) *Dir { return &Dir{path: path} }

// Dir implements ports.AuditAnchorPublisher.
func (d *Dir) Dir() string { return d.path }

// PublishAuditAnchor implements ports.AuditAnchorPublisher.
func (d *Dir) PublishAuditAnchor(_ context.Context, a ports.AuditAnchor) (string, error) {
	return auditverify.PublishAnchorFile(d.path, bundleOf(a))
}

// AnchorPublished implements ports.AuditAnchorPublisher.
func (d *Dir) AnchorPublished(_ context.Context, a ports.AuditAnchor) (bool, error) {
	return auditverify.AnchorFilePublished(d.path, bundleOf(a))
}

// ReadAuditAnchors implements ports.AuditAnchorPublisher.
func (d *Dir) ReadAuditAnchors(ctx context.Context) ([]ports.AuditAnchorFile, error) {
	dir, err := readAnchorDir(ctx, d.path, func() { ports.ReportAuditAnchorReadProgress(ctx) })
	if err != nil {
		return nil, err
	}
	out := make([]ports.AuditAnchorFile, 0, len(dir.Files))
	for _, f := range dir.Files {
		pf := ports.AuditAnchorFile{Path: f.Path, Problem: f.Problem}
		if b := f.Bundle; b != nil {
			pf.Anchor = &ports.AuditAnchor{ChainedEvents: b.ChainedEvents, HeadID: uint(b.HeadID), HeadHash: b.HeadHash,
				KeyVersion: b.KeyVersion, Signature: b.Signature, AnchorToken: b.AnchorToken, AnchorProvider: b.AnchorProvider,
				DeploymentID: b.DeploymentID}
		}
		out = append(out, pf)
	}
	return out, nil
}

// readAnchorDir is auditverify.ReadAnchorDirProgress; tests replace it with
// a slow or hung read (export_test.go).
var readAnchorDir = auditverify.ReadAnchorDirProgress

// CheckAtStart is the boot check of a configured directory (ADR-127 §5.4
// row 1, D2, and A1.2). A directory that is missing, not a directory or
// cannot be read is an error: the start is refused, because a silently
// unmounted volume must not turn rollback detection off. A directory the
// server cannot write into is a warning, not a refusal: ADR-127 A1.2 applies
// fail-closed to reading only, and a write failure must never become an
// outage. The warning is returned for the caller to log. A check that makes
// no progress for stall (a hung mount: the listing or one file does not
// come back) or does not finish by ctx's deadline (a directory too large to
// read in that time) is an error too: it refuses the start instead of
// hanging it. A large directory that is still being read is not a stall.
//
// A directory on a Kubernetes emptyDir or an anonymous Docker volume is
// refused as well (ADR-127 A1.3 row 3, #5423): it is empty and readable, so
// the checks above pass, and the anchors go with the pod or container. The
// mount is read from /proc/self/mountinfo; where that cannot be read (not
// Linux) the check says nothing, and any other read error becomes a warning.
func CheckAtStart(ctx context.Context, path string, stall time.Duration) (warning string, err error) {
	type result struct {
		warning string
		err     error
	}
	// Cancelled on return: a check left behind stops at its next entry and
	// does not create its write probe.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	moved := make(chan struct{}, 1)
	done := make(chan result, 1)
	read := readAnchorDir
	mountinfo, eval := readMountinfo, evalSymlinks
	mount := func(path string) (string, error) { return checkPersistentMount(path, mountinfo, eval) }
	go func() {
		w, err := checkAtStart(ctx, path, read, mount, func() {
			select {
			case moved <- struct{}{}:
			default:
			}
		})
		done <- result{w, err}
	}()
	timer := time.NewTimer(stall)
	defer timer.Stop()
	for {
		select {
		case r := <-done:
			return r.warning, r.err
		case <-moved:
			timer.Reset(stall)
			continue
		case <-timer.C:
			err = fmt.Errorf("audit.anchor_publication.dir %s did not answer the start-up check: no progress for %s (a hung or unresponsive mount? the start is refused rather than run without rollback detection)", path, stall)
		case <-ctx.Done():
			err = fmt.Errorf("audit.anchor_publication.dir %s: the start-up check did not finish: %w (a hung mount, or more files than can be read in that time: prune the directory as docs/configuration.d/audit__anchor_publication__dir.md \"Sizing and retention\" describes; the start is refused rather than run without rollback detection)", path, ctx.Err())
		}
		select {
		case r := <-done: // finished as the bound ended
			if r.err != nil {
				// Most likely the bound's own cancellation: say why it came.
				return "", err
			}
			return r.warning, nil
		default:
			return "", err
		}
	}
}

// readMountinfo is /proc/self/mountinfo; tests replace it (export_test.go).
var readMountinfo = func() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") }

// evalSymlinks is filepath.EvalSymlinks; tests replace it with a hung
// resolution (export_test.go).
var evalSymlinks = filepath.EvalSymlinks

// checkPersistentMount refuses a path on a mount that does not outlive its
// pod or container (internal/mountguard). Resolving the path touches the
// directory's own mount, so it runs inside the stall bound of CheckAtStart.
func checkPersistentMount(path string, mountinfo func() ([]byte, error), resolve func(string) (string, error)) (warning string, err error) {
	b, rerr := mountinfo()
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return "", nil
		}
		return fmt.Sprintf("audit.anchor_publication.dir %s: cannot read /proc/self/mountinfo (%v), so it is not checked that the directory outlives the pod or container", path, rerr), nil
	}
	// A relative path is resolved against the working directory first: the
	// mount table only holds absolute mount points.
	resolved, aerr := filepath.Abs(path)
	if aerr != nil {
		return "", fmt.Errorf("audit.anchor_publication.dir %s: cannot make the path absolute to check its mount: %w", path, aerr)
	}
	if r, serr := resolve(resolved); serr == nil {
		resolved = r
	}
	if f := mountguard.Check(b, resolved); f != nil {
		return "", fmt.Errorf("audit.anchor_publication.dir %s is on the mount %s, %s that is deleted with the pod or container: the anchors would go with it and a rollback of the whole audit trail after a restart would not be detected (ADR-127 A1.3); use a persistent volume (a PersistentVolumeClaim) or a host bind mount for it",
			path, f.MountPoint, f.What())
	}
	return "", nil
}

func checkAtStart(ctx context.Context, path string, read func(context.Context, string, func()) (*auditverify.AnchorDir, error),
	mount func(string) (string, error), progress func()) (warning string, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("audit.anchor_publication.dir %s cannot be used: %w (the server never creates it: create it, or mount its volume, and start again)", path, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("audit.anchor_publication.dir %s is not a directory", path)
	}
	mountWarning, err := mount(path)
	if err != nil {
		return "", err
	}
	defer func() {
		if err == nil && mountWarning != "" {
			warning = strings.TrimSpace(mountWarning + " " + warning)
		}
	}()
	if _, err := read(ctx, path, progress); err != nil {
		return "", fmt.Errorf("audit.anchor_publication.dir: %w (an anchor directory that cannot be read is not treated as empty)", err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("audit.anchor_publication.dir %s: the start-up check stopped: %w", path, err)
	}
	probe, err := os.CreateTemp(path, ".anchor-probe-*.tmp")
	if err != nil {
		return fmt.Sprintf("audit.anchor_publication.dir %s is not writable (%v): checkpoints will not be published until it is, "+
			"and audit verify reports not_proven meanwhile; audit writes and secret operations are not affected", path, err), nil
	}
	name := probe.Name()
	_ = probe.Close()
	if err := os.Remove(name); err != nil {
		return fmt.Sprintf("audit.anchor_publication.dir %s: the write probe %s could not be removed: %v", path, name, err), nil
	}
	return "", nil
}

// bundleOf is the anchor as it is written to (and looked up in) the
// directory. The provider goes through notary.RedactProvider here, at the file
// boundary, as `admin audit export-checkpoint` does: publication only sees
// checkpoints whose provider came from the redacted Provider() (#3762), but a
// row anchored before it holds the full TSA URL with userinfo, a path and a
// query token, and a later path that publishes such a row must not copy it
// into a file meant for off-host storage. internal/core cannot do it: it must
// not import internal/notary (dependency_guard_test.go).
func bundleOf(a ports.AuditAnchor) *auditverify.ExternalAnchorBundle {
	return &auditverify.ExternalAnchorBundle{ChainedEvents: a.ChainedEvents, HeadID: uint64(a.HeadID), HeadHash: a.HeadHash,
		KeyVersion: a.KeyVersion, Signature: a.Signature, AnchorToken: a.AnchorToken, AnchorProvider: notary.RedactProvider(a.AnchorProvider),
		DeploymentID: a.DeploymentID}
}
