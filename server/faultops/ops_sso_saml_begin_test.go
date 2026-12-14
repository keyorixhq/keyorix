package faultops

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// SSO and SAML login begin (FAULTOPS-COVERAGE-1, #5335): GET /auth/sso/{provider}/login
// and GET /auth/saml/{provider}/login are unauthenticated GETs that store one login-state
// row (state, nonce, PKCE verifier or SAML request id) and 302 the browser to the IdP.
// They are state-changing GETs, which the inventory names in stateChangingGETRoutes.
//
// Both providers are the ones every world already wires (wireSSOProviders), and building
// the redirect URL needs no network, so the ops run the real begin path. A fault at the
// login-state write must answer an error with no row, or the redirect with its row;
// never a redirect whose state row is missing (the callback would then refuse the login)
// and never an error that left a row behind.
const (
	restSSOBeginKey  = "REST GET /auth/sso/{provider}/login"
	restSAMLBeginKey = "REST GET /auth/saml/{provider}/login"
)

func ssoBeginExec(path string) func(context.Context, *faultWorld, any) (opResult, error) {
	return func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.httpServer.URL+path, nil)
		if err != nil {
			return opResult{}, err
		}
		// A begin always 302s to the (undialable) IdP; the Location is the outcome.
		client := &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := client.Do(req)
		if err != nil {
			return opResult{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		loc := resp.Header.Get("Location")
		return opResult{
			Success: resp.StatusCode == http.StatusFound && loc != "",
			Detail:  fmt.Sprintf("HTTP %d", resp.StatusCode),
		}, nil
	}
}

func init() {
	registerOps("sso_saml_begin",
		operation{Key: restSSOBeginKey, Execute: ssoBeginExec("/auth/sso/" + fuzzOIDCProviderName + "/login")},
		operation{Key: restSAMLBeginKey, Execute: ssoBeginExec("/auth/saml/" + fuzzSAMLProviderName + "/login")},
	)
	registerOverrides("sso_saml_begin", map[string]overrideEntry{
		restSSOBeginKey:  {StatusFuzzed, "opCatalog[sso_saml_begin] — ops_sso_saml_begin_test.go"},
		restSAMLBeginKey: {StatusFuzzed, "opCatalog[sso_saml_begin] — ops_sso_saml_begin_test.go"},
	})
}
