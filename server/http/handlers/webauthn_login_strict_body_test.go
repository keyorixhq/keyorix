package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWebAuthnLoginRefusesTrailingAndOversizeBody (#5683): the three webauthn
// login handlers read their body with decodeStrictJSONBody under the 64 KiB
// cap, so a body with bytes after the JSON value, or one longer than the cap,
// is refused with 400 BEFORE a login-budget slot is reserved. It does not
// verify the ceremony itself (no credential is registered in this fixture).
func TestWebAuthnLoginRefusesTrailingAndOversizeBody(t *testing.T) {
	e := newFedEnv(t)
	obj := fmt.Sprintf(`{"mfa_challenge":"s","webauthn_session":"t","credential":%s}`, fedAssertion())
	for _, tc := range []struct {
		name, path, body string
		refused          bool
	}{
		{"begin-trailing", "/auth/webauthn/login/begin", `{"mfa_challenge":"s"} x`, true},
		{"begin-oversize-spaces", "/auth/webauthn/login/begin", `{"mfa_challenge":"s"}` + strings.Repeat(" ", 70000), true},
		{"finish-trailing", "/auth/webauthn/login/finish", obj + " x", true},
		{"finish-oversize-spaces", "/auth/webauthn/login/finish", obj + strings.Repeat(" ", 70000), true},
		{"passwordless-trailing", "/auth/webauthn/passwordless/finish", obj + " x", true},
		{"passwordless-oversize-spaces", "/auth/webauthn/passwordless/finish", obj + strings.Repeat(" ", 70000), true},
		{"begin-clean", "/auth/webauthn/login/begin", `{"mfa_challenge":"s"}` + "  \n", false},
		{"finish-clean", "/auth/webauthn/login/finish", obj + "\n", false},
		{"passwordless-clean", "/auth/webauthn/passwordless/finish", obj, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip := e.ip()
			before := e.attempts(ip)
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			r.RemoteAddr = ip
			res := e.do(e.router, r)
			reserved := e.attempts(ip) - before
			if tc.refused {
				if res.code != http.StatusBadRequest || reserved != 0 {
					t.Fatalf("want 400 and no reserved slot, got %d reserved=%d body=%s", res.code, reserved, res.body)
				}
				if !strings.Contains(res.body, errInvalidRequestBody) {
					t.Fatalf("error text %q missing from %s", errInvalidRequestBody, res.body)
				}
				return
			}
			if reserved == 0 {
				t.Fatalf("clean body did not reach the core (code %d): %s", res.code, res.body)
			}
		})
	}
}
