package apiclient

import (
	"io"
	"testing"
)

// TestRouteMissing_Shapes: only the router's own answers (and the older servers' plain
// net/http 404 / empty 405) read as a missing route. The server's real bodies are pinned on
// its side by server/http/api_version_header_test.go and the e2e journey
// TestJourney_CLIVersionSignal drives a real server's missing route through the CLI.
func TestRouteMissing_Shapes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"router 404", 404, `{"code":404,"error":"NotFound","message":"not found","success":false}` + "\n", true},
		{"older server, net/http text", 404, "404 page not found\n", true},
		{"router 405", 405, `{"code":405,"error":"MethodNotAllowed","message":"method not allowed","success":false}`, true},
		{"older server, empty 405", 405, "", true},

		{"secret not found (details.reason)", 404, `{"success":false,"error":"NotFound","message":"Secret not found","code":404,"details":{"reason":"secret_not_found"}}`, false},
		{"router body plus details", 404, `{"success":false,"error":"NotFound","message":"not found","code":404,"details":{"reason":"secret_not_found"}}`, false},
		{"middleware resource 404", 404, `{"error":"NotFound","message":"Resource not found","code":404}`, false},
		{"handler 404 without success key", 404, `{"error":"NotFound","message":"not found","code":404}`, false},
		{"other handler 404", 404, `{"success":false,"error":"NotFound","message":"Notification not found","code":404}`, false},
		{"empty 404", 404, "", false},
		{"ADR-096 403 for absent or not yours", 403, `{"success":false,"error":"Forbidden","message":"not found","code":403}`, false},
		{"router body under another status", 400, `{"code":404,"error":"NotFound","message":"not found","success":false}`, false},
		{"handler 405 with a message", 405, `{"success":false,"error":"MethodNotAllowed","message":"rotation is disabled","code":405}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RouteMissing(tc.status, []byte(tc.body)); got != tc.want {
				t.Fatalf("RouteMissing(%d, %q) = %v, want %v", tc.status, tc.body, got, tc.want)
			}
		})
	}
}

// TestRouteMissing_AdviceFollowsTheServerEpoch: the side to update comes from the epoch the
// server reported on this run.
func TestRouteMissing_AdviceFollowsTheServerEpoch(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"server higher", []string{"2"}, "update the CLI"},
		{"same epoch, older build", []string{"1"}, "update the server"},
		{"server lower", []string{"0"}, "update the server"},
		{"no header", nil, "update the server"},
		{"unreadable header", []string{"x"}, "update the server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer SetVersionNoticeOutput(io.Discard)()
			get(t, NewHardenedHTTPClient(), headerServer(t, 404, tc.values...).URL+"/api/v1/no-such-route")
			if got := RouteMissingAdvice(); got != tc.want {
				t.Fatalf("RouteMissingAdvice() = %q, want %q", got, tc.want)
			}
		})
	}
}
