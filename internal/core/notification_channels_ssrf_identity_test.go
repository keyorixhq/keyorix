package core

import (
	"net"
	"testing"

	"github.com/keyorixhq/keyorix/internal/netutil"
)

// TestChannelDisallowedIPIsPrivateOrLinkLocal pins that the notification-channel
// dial policy is netutil.IsPrivateOrLinkLocal itself. FuzzSSRFGuardDifferential
// moved to internal/netutil with the admin-DSN host guard (SEP S-g1-05) and can no
// longer call this unexported function, so it covers the policy through
// IsPrivateOrLinkLocal; this test keeps that substitution honest across the
// encodings the fuzzer drives.
func TestChannelDisallowedIPIsPrivateOrLinkLocal(t *testing.T) {
	for _, s := range []string{
		"169.254.169.254", "127.0.0.1", "10.0.0.1", "172.16.0.1", "100.64.0.1", "8.8.8.8", "93.184.216.34",
		"::ffff:169.254.169.254", "64:ff9b::7f00:1", "64:ff9b:1::a00:1", "::127.0.0.1",
		"2002:a9fe:a9fe::", "2001::5601:5601", "2002:0808:0808::", "fe80::1", "::1", "2001:db8::1", "2606:4700::1111",
	} {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("%q does not parse", s)
		}
		if got, want := isChannelDisallowedIP(ip), netutil.IsPrivateOrLinkLocal(ip); got != want {
			t.Errorf("%s: isChannelDisallowedIP=%v, IsPrivateOrLinkLocal=%v", s, got, want)
		}
	}
}
