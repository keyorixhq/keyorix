package faultops

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// FAULTOPS-COVERAGE-2 family 3 (#5335): the unauthenticated SSO/SAML login-begin routes. Each
// stores one SSOLoginState row (random state and nonce) and answers with a redirect (OIDC) or
// the IdP request (SAML). The providers are the "fuzzoidc" / "fuzzsaml" ones wireSSOProviders
// already registers for the callback and ACS ops.
const (
	restSSOLoginBeginKey  = "REST GET /auth/sso/{provider}/login"
	restSAMLLoginBeginKey = "REST GET /auth/saml/{provider}/login"
)

func ssoLoginBeginExec(path string) func(ctx context.Context, w *faultWorld, state any) (opResult, error) {
	return func(ctx context.Context, w *faultWorld, _ any) (opResult, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.httpServer.URL+path, nil)
		if err != nil {
			return opResult{}, err
		}
		client := &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := client.Do(req)
		if err != nil {
			return opResult{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		ok := resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusOK
		return opResult{Success: ok, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil
	}
}

func init() {
	noSetup := func(context.Context, *faultWorld) (any, error) { return nil, nil }
	registerOps("sso_login_begin",
		operation{Key: restSSOLoginBeginKey, Setup: noSetup, Execute: ssoLoginBeginExec("/auth/sso/" + fuzzOIDCProviderName + "/login")},
		operation{Key: restSAMLLoginBeginKey, Setup: noSetup, Execute: ssoLoginBeginExec("/auth/saml/" + fuzzSAMLProviderName + "/login")},
	)
	registerOverrides("sso_login_begin", map[string]overrideEntry{
		restSSOLoginBeginKey:  {StatusFuzzed, "opCatalog[sso_login_begin] — ops_sso_login_begin_test.go, swept by TestFaultopsCoverage2Sweep"},
		restSAMLLoginBeginKey: {StatusFuzzed, "opCatalog[sso_login_begin] — ops_sso_login_begin_test.go, swept by TestFaultopsCoverage2Sweep"},
	})
	faultopsCoverage2SweepOps = append(faultopsCoverage2SweepOps, restSSOLoginBeginKey, restSAMLLoginBeginKey)
	// FuzzAuditCompleteness: begin is an unauthenticated redirect that stores one SSOLoginState
	// row and counts one begin attempt on the per-IP budget; it names no principal and changes
	// no account. The audited step is the callback / ACS that completes the login.
	knownUnauditedOperations[restSSOLoginBeginKey] = true
	knownUnauditedOperations[restSAMLLoginBeginKey] = true
}
