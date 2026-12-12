package admin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

const (
	testEmptyDirRoot = "/var/lib/kubelet/pods/0a1b2c3d/volumes/kubernetes.io~empty-dir/tmp"
	testAnonRoot     = "/var/lib/docker/volumes/3f1c9a0e5b7d2c4a8e6f1b0d9c3a5e7f2b4d6a8c0e1f3a5b7c9d1e3f5a7b9c1d/_data"
	testNamedRoot    = "/var/lib/docker/volumes/keyorix-recovery/_data"
	testHostPathRoot = "/srv/keyorix-recovery"
	testPVCRoot      = "/"
)

// mountedAt is one /proc/self/mountinfo line: root is the mount's root on its
// filesystem (field 4), point where it is mounted.
type mountedAt struct{ root, point string }

// pinMountinfo runs the REAL containerSheetDirCheck against a mountinfo made of
// the given mounts (plus an overlay "/"), in a container. The device and tmpfs
// half is passed: the test machine's temp directories may be on "/" or tmpfs.
func pinMountinfo(t *testing.T, mounts ...mountedAt) {
	t.Helper()
	setInContainer(t, true)
	body := "29 1 0:26 / / rw,relatime - overlay overlay rw\n"
	for i, m := range mounts {
		body += fmt.Sprintf("%d 29 259:1 %s %s rw,relatime - ext4 /dev/nvme0n1p1 rw\n", 3000+i, m.root, m.point)
	}
	origRead, origDev := readProcFile, sheetDirDeviceCheck
	t.Cleanup(func() { readProcFile, sheetDirDeviceCheck = origRead, origDev })
	readProcFile = func(path string) ([]byte, error) {
		if path == "/proc/self/mountinfo" {
			return []byte(body), nil
		}
		return nil, os.ErrNotExist
	}
	sheetDirDeviceCheck = func(string) error { return nil }
}

func requireMountRefusal(t *testing.T, msg, point, what string) {
	t.Helper()
	assert.Contains(t, msg, "on the mount "+point+", "+what)
	assert.Contains(t, msg, "persistent volume")
	assert.Contains(t, msg, "host bind mount")
	assert.Contains(t, msg, "stdout")
}

// #5423: an emptyDir without medium Memory (the chart's /tmp) and an anonymous
// Docker volume are other devices than "/" and not tmpfs, so the device check
// accepted them and generation N+1 was stored with the only copy of the key on
// a volume deleted with the pod. Entry point 1: the unattended rotate.
func TestRotateUnattended_Container_NonPersistentMount_RefusedBeforeAnyKey(t *testing.T) {
	for _, tc := range []struct{ name, root, what string }{
		{"kubernetes emptyDir", testEmptyDirRoot, "a Kubernetes emptyDir volume"},
		{"docker anonymous volume", testAnonRoot, "an anonymous container volume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			sheet := sheetPath(t)
			dir := filepath.Dir(sheet)
			pinMountinfo(t, mountedAt{tc.root, dir})
			before := *env.record(t)

			key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
			require.Error(t, r.err)
			assert.Equal(t, 1, exitCodeOf(r.err))
			assert.Contains(t, r.err.Error(), "Not saved: ")
			assert.Contains(t, r.err.Error(), "nothing was changed")
			requireMountRefusal(t, r.err.Error(), dir, tc.what)
			assert.Equal(t, 0, r.generated, "a key was generated before the path was refused")
			requireKeyNowhere(t, key, r.texts()...)
			requireGone(t, sheet)
			assert.Equal(t, before, *env.record(t))
			env.requireUnchanged(t)
		})
	}
}

// The allow side through the same entry point: a PVC, a hostPath and a named
// Docker volume are written, read back and stored.
func TestRotateUnattended_Container_PersistentMount_Stored(t *testing.T) {
	for _, tc := range []struct{ name, root string }{
		{"persistent volume claim", testPVCRoot},
		{"hostPath", testHostPathRoot},
		{"docker named volume", testNamedRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			sheet := sheetPath(t)
			pinMountinfo(t, mountedAt{testEmptyDirRoot, "/tmp"}, mountedAt{tc.root, filepath.Dir(sheet)})

			key, r := rotateUnattended(t, false, nil, func() { rotateRecoveryKeyFile = sheet })
			require.NoError(t, r.err, "output:\n%s", r.out)
			assert.Equal(t, 1, r.generated)
			rec := env.record(t)
			assert.Equal(t, 2, rec.KeyVersion)
			assert.True(t, recoverykey.Verify(string(key), rec.KeyHash), "the new key does not verify")
			requireSheetHoldsKey(t, sheet, key)
		})
	}
}

// Entry point 2: the ceremony. The emptyDir path is refused with the mount
// named, the operator is asked again, and a sheet on a persistent mount is
// stored; the refused path is never written.
func TestRotateCeremony_Container_EmptyDirRefused_ThenPersistentMountStored(t *testing.T) {
	env := newCeremonyEnv(t)
	key, group7 := pinCeremonyKey(t)
	chdirTest(t, t.TempDir())
	good := sheetPath(t)
	bad := sheetPath(t)
	pinMountinfo(t, mountedAt{testEmptyDirRoot, filepath.Dir(bad)}, mountedAt{testPVCRoot, filepath.Dir(good)})

	in := newScriptedInput(t, "s\n"+bad+"\ns\n"+good+"\nc\n", func() string { return "11111\n" + group7 + "\n" })
	out := &fakeTerminalOut{}
	var err error
	_, _ = captureStdout(t, func() error { err = runRecoveryKeyCeremony(context.Background(), env.cfg, in, out); return nil })
	require.NoError(t, err, "output:\n%s", out.String())

	o := out.String()
	requireNoKeyOnScreen(t, o, key)
	assert.Contains(t, o, "Not saved: "+filepath.Dir(bad)+" is on the mount "+filepath.Dir(bad)+", a Kubernetes emptyDir volume")
	assert.Contains(t, o, "persistent volume")
	assert.Contains(t, o, "Saved "+good+" (0600). Read it back: matches.")
	requireGone(t, bad)
	assert.Equal(t, 2, env.record(t).KeyVersion)
}

// Fail closed: without a readable mountinfo the check cannot tell, and the
// sheet is the only copy of the key.
func TestSheetDirMountCheck_UnreadableMountinfo_Refused(t *testing.T) {
	err := sheetDirMountCheck("/data/keys", func(string) ([]byte, error) { return nil, errors.New("permission denied") })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot tell whether /data/keys outlives the container")
	assert.Contains(t, err.Error(), "permission denied")
}

// The error text names the mount and the directory only: no key, no mountinfo
// line (host paths of the node's kubelet directory stay out of the message).
func TestSheetDirMountCheck_MessageDoesNotRepeatMountRoot(t *testing.T) {
	pinMountinfo(t, mountedAt{testEmptyDirRoot, "/tmp"})
	err := containerSheetDirCheck("/tmp/sheets")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "/tmp/sheets is on the mount /tmp, a Kubernetes emptyDir volume")
	assert.NotContains(t, err.Error(), "/var/lib/kubelet")
}
