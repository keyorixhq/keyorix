package admin

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

// procFiles is a fake /proc: a missing entry is an unreadable file.
func procFiles(files map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		if s, ok := files[path]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}
}

const (
	hostCgroup = "0::/init.scope\n"
	hostMounts = "26 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"40 26 0:35 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw\n" +
		// A host that runs containers lists their directories as mount POINTS.
		"512 26 0:77 / /var/lib/docker/containers/0123456789ab/mounts/shm rw,nosuid shared:310 - tmpfs shm rw,size=65536k\n" +
		"513 26 0:78 / /var/lib/kubelet/pods/aaaa/volumes/kubernetes.io~secret/tok ro shared:320 - tmpfs tmpfs rw\n" +
		"514 26 0:79 / /run/containerd/io.containerd.grpc.v1.cri/sandboxes/bbbb/shm rw shared:330 - tmpfs shm rw\n"
)

// Containers without /.dockerenv are recognised from /proc, one row per
// runtime, and a plain host is not a container.
func TestContainerFromProc_PerRuntime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"plain host", map[string]string{"/proc/1/cgroup": hostCgroup, "/proc/self/mountinfo": hostMounts}, false},
		{"plain host, cgroup v1", map[string]string{"/proc/1/cgroup": "12:memory:/init.scope\n1:name=systemd:/init.scope\n"}, false},
		{"nothing readable", map[string]string{}, false},
		{"docker, cgroup v1", map[string]string{"/proc/1/cgroup": "12:memory:/docker/0123456789abcdef\n"}, true},
		{"docker, systemd driver", map[string]string{"/proc/1/cgroup": "0::/system.slice/docker-0123456789abcdef.scope\n"}, true},
		{"containerd under the kubelet", map[string]string{"/proc/1/cgroup": "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-0123.scope\n"}, true},
		{"CRI-O", map[string]string{"/proc/1/cgroup": "0::/kubepods.slice/kubepods-pod1.slice/crio-0123.scope\n"}, true},
		{"podman", map[string]string{"/proc/1/cgroup": "0::/machine.slice/libpod-0123.scope/container\n"}, true},
		{"ECS", map[string]string{"/proc/1/cgroup": "9:cpu:/ecs/0123abcd/0123abcd-4567\n"}, true},
		{"cgroup v2 private namespace, docker mountinfo", map[string]string{
			"/proc/1/cgroup":       "0::/\n",
			"/proc/self/mountinfo": "700 600 8:1 /var/lib/docker/containers/0123/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda1 rw\n",
		}, true},
		{"cgroup v2 private namespace, containerd sandbox", map[string]string{
			"/proc/1/cgroup":       "0::/\n",
			"/proc/self/mountinfo": "700 600 8:1 /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/0123/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n",
		}, true},
		{"cgroup v2 private namespace, CRI-O and podman", map[string]string{
			"/proc/1/cgroup":       "0::/\n",
			"/proc/self/mountinfo": "700 600 8:1 /var/lib/containers/storage/overlay-containers/0123/userdata/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n",
		}, true},
		{"kubelet pod files", map[string]string{
			"/proc/1/cgroup":       "0::/\n",
			"/proc/self/mountinfo": "700 600 8:1 /var/lib/kubelet/pods/aaaa/etc-hosts /etc/hosts rw - ext4 /dev/sda1 rw\n",
		}, true},
		{"ECS, mountinfo only (docker agent)", map[string]string{
			"/proc/1/cgroup":       "0::/\n",
			"/proc/self/mountinfo": "700 600 259:1 /docker/containers/0123/hostname /etc/hostname rw - ext4 /dev/nvme0n1p1 rw\n",
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, containerFromProc(procFiles(tc.files)))
		})
	}
}

// ceremonyInContainer reads /proc through the readProcFile seam, and the
// kubelet's variable still counts.
func TestCeremonyInContainer_UsesProcMarkersAndKubernetesVariable(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	setInContainer(t, false)
	assert.False(t, ceremonyInContainer())

	readProcFile = procFiles(map[string]string{"/proc/1/cgroup": "0::/kubepods.slice/crio-0123.scope\n"})
	assert.True(t, ceremonyInContainer(), "CRI-O without /.dockerenv")

	readProcFile = func(string) ([]byte, error) { return nil, errors.New("denied") }
	assert.False(t, ceremonyInContainer(), "unreadable /proc is no marker")
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	assert.True(t, ceremonyInContainer())
}
