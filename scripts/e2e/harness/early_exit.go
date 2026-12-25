// No build tag, like health_identity.go: pure decision logic over the
// child's log bytes, so its unit test runs in the default `go test ./...`.

package harness

import "strings"

// earlyExitTailLines is how many of the child's last log lines (its stdout
// and stderr, which share s.LogPath) WaitHealthy quotes when a boot fails.
const earlyExitTailLines = 20

// bindFailureMarkers are the listen errors a lost FreeTCPPort race leaves in
// the child's log: net.Listen's EADDRINUSE text on unix, WSAEADDRINUSE on
// Windows.
var bindFailureMarkers = []string{"address already in use", "Only one usage of each socket address"}

// childLostBindRace reports whether log, the output of a child that exited
// before answering healthy, shows it failed to bind its port: the only early
// exit WaitHealthy retries on a new port (#2459). Any other early exit (a
// config refusal, a missing key, a crash) is not a port race and must fail
// on the first attempt with the child's own words, not be retried five
// times and reported as one.
func childLostBindRace(log []byte) bool {
	s := string(log)
	for _, m := range bindFailureMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// logTail returns the last n lines of log, without a trailing newline.
func logTail(log []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(log), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
