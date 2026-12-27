package siem

import (
	"testing"
	"time"
)

// Red/green proof for CORE-ARCH-B7-1: this site now uses netutil.IsLoopbackHost,
// so plaintext http is accepted for every loopback spelling D5 names and still
// refused for everything else.

func TestLoopbackHostCanonical_Endpoint(t *testing.T) {
	for _, ep := range []string{"http://LOCALHOST:8088/collector", "http://127.0.0.2:8088/collector"} {
		f, err := newForwarder(Config{Enabled: true, Provider: ProviderWebhook, Endpoint: ep}, time.Millisecond)
		if err != nil {
			t.Errorf("newForwarder(%q) = %v, want nil (loopback)", ep, err)
			continue
		}
		f.Close()
	}
	for _, ep := range []string{"http://localhost.:8088/collector", "http://siem.example.com/collector"} {
		f, err := newForwarder(Config{Enabled: true, Provider: ProviderWebhook, Endpoint: ep}, time.Millisecond)
		if err == nil {
			f.Close()
			t.Errorf("newForwarder(%q) = nil error, want a plaintext refusal", ep)
		}
	}
}
