package configspace

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_Posture(t *testing.T) {
	for h, want := range map[string]bool{"LOCALHOST": true, "127.0.0.2": true, "[::1]": true, "localhost.": false, "0.0.0.0": false} {
		if got := isLoopbackHost(h); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", h, got, want)
		}
	}
}
