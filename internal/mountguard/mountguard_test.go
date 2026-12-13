package mountguard

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	anonHex = "3f1c9a0e5b7d2c4a8e6f1b0d9c3a5e7f2b4d6a8c0e1f3a5b7c9d1e3f5a7b9c1d"

	rootLine = "29 1 0:26 / / rw,relatime - overlay overlay rw,lowerdir=/x\n"

	// The kubelet's emptyDir (default medium): a directory under the pod's own
	// directory on the node disk, another device than "/" and not tmpfs.
	emptyDirLine = "3021 2990 259:1 /var/lib/kubelet/pods/0a1b2c3d/volumes/kubernetes.io~empty-dir/tmp /tmp rw,relatime - ext4 /dev/nvme0n1p1 rw\n"

	// A PVC (CSI) has its own filesystem and root "/"; a local PV and a hostPath
	// show the host's directory as the root.
	pvcLine      = "3030 2990 259:3 / /recovery rw,relatime - ext4 /dev/nvme1n1 rw\n"
	localPVLine  = "3031 2990 259:1 /var/lib/kubelet/pods/0a1b2c3d/volumes/kubernetes.io~local-volume/pv-1 /recovery rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
	hostPathLine = "3032 2990 259:1 /srv/keyorix-recovery /recovery rw,relatime - ext4 /dev/nvme0n1p1 rw\n"

	anonVolumeLine   = "812 790 8:1 /var/lib/docker/volumes/" + anonHex + "/_data /data rw,relatime - ext4 /dev/sda1 rw\n"
	podmanAnonLine   = "813 790 8:1 /home/u/.local/share/containers/storage/volumes/" + anonHex + "/_data /data rw,relatime - ext4 /dev/sda1 rw\n"
	ownPartitionLine = "814 790 8:17 /volumes/" + anonHex + "/_data /data rw,relatime - ext4 /dev/sdb1 rw\n"
	namedVolumeLine  = "815 790 8:1 /var/lib/docker/volumes/keyorix-recovery/_data /data rw,relatime - ext4 /dev/sda1 rw\n"
	bindMountLine    = "816 790 8:1 /media/usb/keyorix /data rw,relatime - ext4 /dev/sda1 rw\n"
)

func TestCheck_Refuses(t *testing.T) {
	for _, tc := range []struct {
		name, mountinfo, dir string
		kind                 Kind
		point                string
	}{
		{"emptyDir at /tmp", rootLine + emptyDirLine, "/tmp", EmptyDir, "/tmp"},
		{"emptyDir, directory below the mount", rootLine + emptyDirLine, "/tmp/sheets/a", EmptyDir, "/tmp"},
		{"emptyDir with a subPath", rootLine + strings.Replace(emptyDirLine, "empty-dir/tmp", "empty-dir/tmp/keys", 1), "/tmp", EmptyDir, "/tmp"},
		{"docker anonymous volume", rootLine + anonVolumeLine, "/data", AnonymousVolume, "/data"},
		{"docker anonymous volume, subdirectory", rootLine + anonVolumeLine, "/data/keys", AnonymousVolume, "/data"},
		{"podman anonymous volume", rootLine + podmanAnonLine, "/data", AnonymousVolume, "/data"},
		{"anonymous volume, runtime directory on its own partition", rootLine + ownPartitionLine, "/data", AnonymousVolume, "/data"},
		{"mount point with an escaped space", rootLine + strings.Replace(emptyDirLine, " /tmp ", ` /my\040tmp `, 1), "/my tmp/x", EmptyDir, "/my tmp"},
		{"the later mount on the same point is on top", rootLine + pvcLine + strings.Replace(emptyDirLine, " /tmp ", " /recovery ", 1), "/recovery", EmptyDir, "/recovery"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Check([]byte(tc.mountinfo), tc.dir)
			require.NotNil(t, f)
			assert.Equal(t, tc.kind, f.Kind)
			assert.Equal(t, tc.point, f.MountPoint)
			assert.NotEmpty(t, f.Root)
			assert.NotEmpty(t, f.What())
		})
	}
}

// The allow side: the guard must not become "refuse everything".
func TestCheck_Allows(t *testing.T) {
	for _, tc := range []struct{ name, mountinfo, dir string }{
		{"PVC", rootLine + emptyDirLine + pvcLine, "/recovery"},
		{"PVC, directory below the mount", rootLine + pvcLine, "/recovery/sheets"},
		{"local PV", rootLine + localPVLine, "/recovery"},
		{"hostPath", rootLine + hostPathLine, "/recovery"},
		{"docker named volume", rootLine + namedVolumeLine, "/data"},
		{"docker bind mount", rootLine + bindMountLine, "/data"},
		{"a PVC mounted below an emptyDir wins by the longer mount point", rootLine + emptyDirLine + strings.Replace(pvcLine, " /recovery ", " /tmp/sheets ", 1), "/tmp/sheets/a"},
		{"the later mount on the same point is on top", rootLine + emptyDirLine + strings.Replace(pvcLine, " /recovery ", " /tmp ", 1), "/tmp"},
		{"a sibling with the same name prefix is not below the mount", rootLine + emptyDirLine, "/tmpfoo"},
		{"only the root mount", rootLine, "/data"},
		{"emptyDir on another mount than the one holding dir", rootLine + emptyDirLine, "/var/lib/keyorix"},
		{"look-alike plugin directory", rootLine + strings.Replace(emptyDirLine, "kubernetes.io~empty-dir/tmp", "kubernetes.io~empty-dirs/tmp", 1), "/tmp"},
		{"63 hex characters is not an anonymous volume", rootLine + strings.Replace(anonVolumeLine, anonHex, anonHex[1:], 1), "/data"},
		{"empty mountinfo", "", "/data"},
		{"garbage lines", "x\n\n- -\n", "/data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Nil(t, Check([]byte(tc.mountinfo), tc.dir))
		})
	}
}

// Only the root field counts: a host that runs containers lists these paths as
// mount POINTS or sources, which must not refuse a directory on that host.
func TestCheck_OnlyTheRootFieldCounts(t *testing.T) {
	host := rootLine +
		"900 29 8:1 / /var/lib/kubelet/pods/0a1b/volumes/kubernetes.io~empty-dir/tmp rw - ext4 /dev/sda1 rw\n" +
		"901 29 8:1 / /srv/data rw - ext4 /var/lib/docker/volumes/" + anonHex + "/_data rw\n"
	assert.Nil(t, Check([]byte(host), "/srv/data"))
	assert.Nil(t, Check([]byte(host), "/etc"))
}

func TestUnescape(t *testing.T) {
	assert.Equal(t, "/a b", unescape(`/a\040b`))
	assert.Equal(t, "/a\\b", unescape(`/a\134b`))
	assert.Equal(t, `/a\zz`, unescape(`/a\zz`))
	assert.Equal(t, `/end\04`, unescape(`/end\04`), "a truncated escape is kept")
	assert.Equal(t, "/plain", unescape("/plain"))
}

// A relative dir cannot be matched against mount points: it is refused, not
// answered as persistent because only "/" is a prefix of it.
func TestCheck_RelativeDirFailsClosed(t *testing.T) {
	for _, dir := range []string{"anchors", "./tmp", "", "../tmp/keys"} {
		t.Run(dir, func(t *testing.T) {
			f := Check([]byte(rootLine+emptyDirLine+pvcLine), dir)
			require.NotNil(t, f)
			assert.Equal(t, NotAbsolute, f.Kind)
			assert.Equal(t, dir, f.MountPoint)
			assert.Contains(t, f.What(), "not absolute")
		})
	}
}
