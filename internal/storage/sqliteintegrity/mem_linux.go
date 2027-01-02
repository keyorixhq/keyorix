//go:build linux

package sqliteintegrity

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"strconv"
	"strings"
)

// AvailableMemory is the memory a pre-read can fill without pushing itself
// out: MemAvailable from /proc/meminfo, lowered to what the process's cgroup
// still allows when it has a limit (a 128 MB container on a large host).
// Page cache counts as free in both, because the kernel gives it back.
func AvailableMemory() (free uint64, source string, ok bool) {
	if kb, found := fieldKB("/proc/meminfo", "MemAvailable:"); found {
		free, source, ok = kb*1024, "MemAvailable", true
	}
	if limit, used, found := cgroupLimitAndUse(); found {
		left := uint64(0)
		if used < limit {
			left = limit - used
		}
		if !ok || left < free {
			free, source, ok = left, "cgroup memory limit", true
		}
	}
	return free, source, ok
}

// cgroupLimitAndUse reads the tightest cgroup v2 limit on the process's own
// cgroup and its ancestors (memory.max; a systemd unit's MemoryMax= sits on
// the unit's cgroup, not on /sys/fs/cgroup itself), or the v1 one
// (memory.limit_in_bytes), with the memory in use there without the page
// cache. It returns the smallest limit-minus-use found.
func cgroupLimitAndUse() (limit, used uint64, ok bool) {
	root := "/sys/fs/cgroup"
	for _, dir := range cgroupV2Dirs(root, "/proc/self/cgroup") {
		l, found := readUint(dir + "/memory.max")
		if !found {
			continue
		}
		cur, found := readUint(dir + "/memory.current")
		if !found {
			continue
		}
		file, _ := statField(dir+"/memory.stat", "file")
		u := sub(cur, file)
		if !ok || sub(l, u) < sub(limit, used) {
			limit, used, ok = l, u, true
		}
	}
	if ok {
		return limit, used, true
	}
	if limit, found := readUint(root + "/memory/memory.limit_in_bytes"); found && limit < 1<<60 {
		cur, found := readUint(root + "/memory/memory.usage_in_bytes")
		cache, _ := statField(root+"/memory/memory.stat", "total_cache")
		if found {
			return limit, sub(cur, cache), true
		}
	}
	return 0, 0, false
}

// cgroupV2Dirs lists the process's own cgroup v2 directory and every ancestor
// up to root, read from the "0::<path>" line of selfCgroup. Inside a container
// with its own cgroup namespace that path is "/" and the list is just root.
func cgroupV2Dirs(root, selfCgroup string) []string {
	dirs := []string{root}
	b, err := os.ReadFile(selfCgroup) // #nosec G304 -- fixed kernel interface path
	if err != nil {
		return dirs
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		rel, found := strings.CutPrefix(line, "0::")
		if !found {
			continue
		}
		rel = path.Clean("/" + strings.TrimSpace(rel))
		for rel != "/" && rel != "." {
			dirs = append(dirs, root+rel)
			rel = path.Dir(rel)
		}
	}
	return dirs
}

func sub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// readUint reads a file holding one number; "max" (no limit) is not a number.
func readUint(path string) (uint64, bool) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed kernel interface paths
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

func statField(path, key string) (uint64, bool) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed kernel interface paths
	if err != nil {
		return 0, false
	}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		k, v, found := strings.Cut(s.Text(), " ")
		if found && k == key {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

func fieldKB(path, key string) (uint64, bool) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed kernel interface paths
	if err != nil {
		return 0, false
	}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		if rest, found := strings.CutPrefix(s.Text(), key); found {
			n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
