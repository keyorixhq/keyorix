//go:build e2e && linux

package harness

import (
	"os"
	"strconv"
	"strings"
)

// processStart returns an opaque start-time token for pid (clock ticks since boot, field 22 of
// /proc/<pid>/stat), and false if it cannot be read.
func processStart(pid int) (string, bool) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") // #nosec G304 -- fixed /proc path built from an int
	if err != nil {
		return "", false
	}
	// The command name (field 2) is parenthesised and may contain spaces; fields resume after the last ')'.
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", false
	}
	fields := strings.Fields(s[i+1:]) // fields[0] is field 3 (state)
	const startIdx = 22 - 3
	if len(fields) <= startIdx {
		return "", false
	}
	return fields[startIdx], true
}
