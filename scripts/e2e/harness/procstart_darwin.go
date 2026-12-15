//go:build e2e && darwin

package harness

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// processStart returns an opaque start-time token for pid (kinfo_proc p_starttime), and false if
// it cannot be read.
func processStart(pid int) (string, bool) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp.Proc.P_starttime.Sec == 0 {
		return "", false
	}
	return strconv.FormatInt(int64(kp.Proc.P_starttime.Sec), 10) + "." + strconv.FormatInt(int64(kp.Proc.P_starttime.Usec), 10), true
}
