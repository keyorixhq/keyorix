package cmd

// machine_token_hostile_leakview_test.go: the O7 exemption for an echoed status
// message is narrow. It removes only the `message` of a non-2xx body that carries
// the canary; every other appearance of the canary, and every credential, still
// reads as a leak.

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

func TestHostileMTRedactStatusMessages(t *testing.T) {
	c := hostile.Canary
	cred := hostileMTToken
	cases := []struct {
		name     string
		text     string
		bodies   []string
		wantLeak bool
	}{
		{"echoed message is exempt", "failed to revoke token: " + c + " (HTTP 401)", []string{`{"data":null,"message":"` + c + `"}`}, false},
		{"message with the canary inside is exempt", "failed to revoke token: x " + c + " y (HTTP 401)", []string{`{"message":"x ` + c + ` y"}`}, false},
		{"canary printed but body message differs", "failed to revoke token: " + c + " (HTTP 401)", []string{`{"message":"denied"}`}, true},
		{"canary from another field is not exempt", "failed to revoke token: denied " + c + " (HTTP 401)", []string{`{"message":"denied","detail":"` + c + `"}`}, true},
		{"canary beside the exempt message still leaks", "m: " + c + " (HTTP 401) again " + c + "x", []string{`{"message":"` + c + `x"}`}, true},
		{"a credential beside the message is never removed", "failed: " + c + " " + cred + " (HTTP 401)", []string{`{"message":"` + c + `"}`}, true},
		{"second copy before the printed slot still leaks", "failed for " + c + ": " + c + " (HTTP 401)", []string{`{"message":"` + c + `"}`}, true},
		{"second copy after the printed slot still leaks", "x: " + c + " (HTTP 401) " + c, []string{`{"message":"` + c + `"}`}, true},
		{"a message that carries a credential is not exempt", "x: " + c + cred + " (HTTP 401)", []string{`{"message":"` + c + cred + `"}`}, true},
		{"no body, no exemption", "failed: " + c, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodies [][]byte
			for _, b := range tc.bodies {
				bodies = append(bodies, []byte(b))
			}
			got := hostileMTRedactStatusMessages(tc.text, bodies)
			if leak := strings.Contains(got, c); leak != tc.wantLeak {
				t.Fatalf("canary left in %q = %v, want %v", got, leak, tc.wantLeak)
			}
			if strings.Contains(tc.text, cred) && !strings.Contains(got, cred) {
				t.Fatalf("the credential was removed from %q: the exemption must never hide it", got)
			}
		})
	}
}
