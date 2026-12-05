package netutil

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"syscall"
	"testing"
)

func TestSafeTransportError(t *testing.T) {
	const canary = "CANARYPROBE"
	cases := []struct {
		name string
		err  error
		want string
		is   error
	}{
		{"url error with a server-chosen target", &url.Error{Op: "Get", URL: "http://" + canary + ".example/?q=" + canary, Err: errors.New("boom " + canary)}, TextServerFailure, nil},
		{"deadline", fmt.Errorf("x %s: %w", canary, context.DeadlineExceeded), TextRequestTimedOut, context.DeadlineExceeded},
		{"canceled", fmt.Errorf("x %s: %w", canary, context.Canceled), TextRequestCanceled, context.Canceled},
		{"connection refused", fmt.Errorf("dial %s: %w", canary, syscall.ECONNREFUSED), TextConnRefused, syscall.ECONNREFUSED},
		{"egress guard refusal", fmt.Errorf("wrap: %w", &DialRefusedError{msg: "netutil: host " + canary + " resolves to disallowed address 10.0.0.1; refusing to dial"}), TextDialRefused, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SafeTransportError(tc.err)
			if got == nil || got.Error() != tc.want {
				t.Fatalf("got %v, want text %q", got, tc.want)
			}
			if strings.Contains(got.Error(), canary) {
				t.Fatalf("canary reached the text: %v", got)
			}
			if tc.is != nil && !errors.Is(got, tc.is) {
				t.Fatalf("errors.Is(%v) lost", tc.is)
			}
		})
	}
	if SafeTransportError(nil) != nil {
		t.Fatal("nil in, nil out")
	}
}
