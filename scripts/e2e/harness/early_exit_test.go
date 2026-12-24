// No build tag: runs in the default `go test ./...` (see early_exit.go).

package harness

import (
	"fmt"
	"strings"
	"testing"
)

// TestChildLostBindRace: only a bind failure in the child's log is a port
// race. A config refusal is not, nor is a log with no error at all (a crash
// with no output still is not evidence of a race).
func TestChildLostBindRace(t *testing.T) {
	for _, tc := range []struct {
		name string
		log  string
		want bool
	}{
		{"unix EADDRINUSE", "2026/12/24 21:00:00 HTTP server will bind http://127.0.0.1:41234\n" +
			"2026/12/24 21:00:00 HTTP server failed: listen tcp 127.0.0.1:41234: bind: address already in use\n", true},
		{"windows WSAEADDRINUSE", "listen tcp 127.0.0.1:41234: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted.\n", true},
		{"config refusal", "2026/12/24 21:00:00 Configuration is invalid: server.http.port must be between 1 and 65535\n", false},
		{"no output", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := childLostBindRace([]byte(tc.log)); got != tc.want {
				t.Fatalf("childLostBindRace(%q) = %v, want %v", tc.log, got, tc.want)
			}
		})
	}
}

func TestLogTail(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	got := logTail([]byte(b.String()), earlyExitTailLines)
	lines := strings.Split(got, "\n")
	if earlyExitTailLines != 20 || len(lines) != 20 || lines[0] != "line 6" || lines[19] != "line 25" {
		t.Fatalf("logTail(25 lines, %d) = %q, want the 20 lines 6..25 (WaitHealthy quotes 20)", earlyExitTailLines, got)
	}
	if got := logTail([]byte("only\n"), 20); got != "only" {
		t.Fatalf("logTail(1 line, 20) = %q, want %q", got, "only")
	}
	if got := logTail(nil, 20); got != "" {
		t.Fatalf("logTail(nil, 20) = %q, want empty", got)
	}
}
