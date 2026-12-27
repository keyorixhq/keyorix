package main

import "testing"

// Red/green proof for CORE-ARCH-B7-1: bindScopeNote now uses netutil.IsLoopbackHost,
// so no loopback spelling gets the network-reachable warning and every other
// host still does.

func TestLoopbackHostCanonical_BindScopeNote(t *testing.T) {
	for _, host := range []string{"LOCALHOST", "127.0.0.2", "::1"} {
		if note := bindScopeNote(host); note != "" {
			t.Errorf("bindScopeNote(%q) = %q, want empty (loopback)", host, note)
		}
	}
	for _, host := range []string{"localhost.", "keyorix.example.com", "0.0.0.0"} {
		if note := bindScopeNote(host); note == "" {
			t.Errorf("bindScopeNote(%q) = empty, want a reachable-from-network warning", host)
		}
	}
}
