//go:build linux

package sqliteintegrity

import (
	"bufio"
	"bytes"
	"os"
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

// cgroupLimitAndUse reads the cgroup v2 limit (memory.max) or the v1 one
// (memory.limit_in_bytes) and the memory in use without the page cache.
func cgroupLimitAndUse() (limit, used uint64, ok bool) {
	if limit, ok := readUint("/sys/fs/cgroup/memory.max"); ok {
		cur, ok1 := readUint("/sys/fs/cgroup/memory.current")
		file, _ := statField("/sys/fs/cgroup/memory.stat", "file")
		if ok1 {
			return limit, sub(cur, file), true
		}
	}
	if limit, ok := readUint("/sys/fs/cgroup/memory/memory.limit_in_bytes"); ok && limit < 1<<60 {
		cur, ok1 := readUint("/sys/fs/cgroup/memory/memory.usage_in_bytes")
		cache, _ := statField("/sys/fs/cgroup/memory/memory.stat", "total_cache")
		if ok1 {
			return limit, sub(cur, cache), true
		}
	}
	return 0, 0, false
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
