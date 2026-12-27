package netutil

import "testing"

// TestIsLoopbackHost pins the canonical loopback rule (decision D5): "localhost"
// in any case, or a loopback IP literal. Bracketed, host:port and trailing-dot
// forms are refused; only loopback is ever accepted.
func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"LOCALHOST", true},
		{"LocalHost", true},
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"127.255.255.254", true},
		{"::1", true},
		{"0:0:0:0:0:0:0:1", true},
		{"::ffff:127.0.0.1", true},
		{"[::1]", false},          // bracketed literal: callers pass url.URL.Hostname, which strips brackets
		{"localhost.", false},     // FQDN form: no replaced copy accepted it; the stricter answer is kept
		{"localhost:8080", false}, // host:port is not a host
		{"127.0.0.1:8080", false},
		{"", false},
		{"10.0.0.1", false},
		{"0.0.0.0", false},
		{"::", false},
		{"128.0.0.1", false},
		{"169.254.169.254", false},
		{"example.com", false},
		{"localhost.example.com", false},
		{"mylocalhost", false},
	}
	for _, c := range cases {
		if got := IsLoopbackHost(c.host); got != c.want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}
