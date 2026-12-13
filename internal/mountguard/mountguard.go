// Package mountguard reads /proc/self/mountinfo to recognise a directory that
// sits on a volume a container runtime deletes together with the pod or
// container, though it is another device than "/" and is not tmpfs: a
// Kubernetes emptyDir (the kubelet's own directory on the node disk) and an
// anonymous Docker or Podman volume. A device or filesystem-type check cannot
// see either; the mount's ROOT field (the 4th) can.
//
// The package only classifies the text it is given. Reading the file, and what
// an unreadable file means, is the caller's decision.
package mountguard

import (
	"regexp"
	"strconv"
	"strings"
)

// Kind is why a mount does not outlive its pod or container.
type Kind int

const (
	// EmptyDir is a Kubernetes emptyDir volume without medium Memory: a
	// directory under the pod's directory on the node, removed with the pod.
	EmptyDir Kind = iota + 1
	// AnonymousVolume is a Docker or Podman volume the runtime named itself
	// (64 hex characters): `docker run -v /data`. It is removed with the
	// container under --rm or `docker rm -v`, and not carried over when the
	// container is recreated.
	AnonymousVolume
	// NotAbsolute is a dir that is not an absolute path: no mount point can be
	// matched against it, so it is refused rather than answered as persistent.
	NotAbsolute
)

// Finding is the mount that holds a directory and why it is not persistent.
type Finding struct {
	Kind       Kind
	MountPoint string // where the volume is mounted inside this mount namespace
	Root       string // the mount's root on its filesystem (mountinfo field 4)
}

// What names the kind of volume for an operator message.
func (f *Finding) What() string {
	switch f.Kind {
	case EmptyDir:
		return "a Kubernetes emptyDir volume"
	case NotAbsolute:
		return "a path that is not absolute, so the volume that holds it cannot be determined and it is treated as one"
	}
	return "an anonymous container volume"
}

const emptyDirRootMarker = "/kubernetes.io~empty-dir/"

// anonymousVolumeRoot matches the root of an anonymous volume: the runtime's
// volumes directory, a 64-hex name, then _data. Docker, Podman and a data
// directory on its own partition (where the root starts at /volumes/) all
// share the tail; a volume a user names with exactly 64 hex characters is the
// only look-alike.
var anonymousVolumeRoot = regexp.MustCompile(`(?:^|/)volumes/[0-9a-f]{64}/_data(?:/|$)`)

type mountEntry struct {
	root, point string
}

// Check returns the finding for dir (an absolute path, symlinks resolved by the
// caller) or nil when the mount that holds it shows neither signature. The
// mount that holds dir is the one with the longest mount point that is a path
// prefix of dir; of several on the same point the last listed is on top. A dir
// that is not absolute fails closed: a NotAbsolute finding with dir as its
// MountPoint.
func Check(mountinfo []byte, dir string) *Finding {
	if !strings.HasPrefix(dir, "/") {
		return &Finding{Kind: NotAbsolute, MountPoint: dir}
	}
	var best *mountEntry
	for line := range strings.SplitSeq(string(mountinfo), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		e := mountEntry{root: unescape(f[3]), point: unescape(f[4])}
		if !isPrefix(e.point, dir) {
			continue
		}
		if best == nil || len(e.point) >= len(best.point) {
			best = &e
		}
	}
	if best == nil {
		return nil
	}
	switch {
	case strings.Contains(best.root+"/", emptyDirRootMarker):
		return &Finding{Kind: EmptyDir, MountPoint: best.point, Root: best.root}
	case anonymousVolumeRoot.MatchString(best.root):
		return &Finding{Kind: AnonymousVolume, MountPoint: best.point, Root: best.root}
	}
	return nil
}

// isPrefix reports whether mount point is dir or one of its parents.
func isPrefix(point, dir string) bool {
	if point == "/" {
		return true
	}
	return dir == point || strings.HasPrefix(dir, point+"/")
}

// unescape decodes the octal escapes mountinfo uses in paths (\040 for a space,
// \011, \012, \134); anything else is kept as written.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
