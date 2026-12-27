package resguard

import "testing"

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_Addr(t *testing.T) {
	for addr, want := range map[string]bool{"LOCALHOST:22": true, "127.0.0.2:80": true, "localhost.:22": false, "0.0.0.0:80": false} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
