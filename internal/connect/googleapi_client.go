// googleapi_client.go — the http.Client every Google REST SDK service (google.golang.org/api/<svc>/v<N>)
// is built with: Google auth layered over HardenedTransport, a timeout, redirects refused.
// Callers: the gcp-service-account rotation executor (iam/v1) and the GCP dynamic-secret
// backend (iamcredentials/v1). TestGoogleRESTServicesUseAHardenedHTTPClient
// (internal/egressguard) fails on a NewService call that does not pass option.WithHTTPClient.
//
// A nogcp build (ADR-109 step 6) compiles this file out with the rest of the GCP SDK.
//
//go:build !nogcp

package connect

import (
	"context"
	"net/http"
	"time"

	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
)

// GoogleAPIHTTPClient returns the client to hand a Google REST service via option.WithHTTPClient
// (issue #5821): base (HardenedTransport in production: post-decompression response cap,
// link-local-refusing dialer) with timeout and redirects refused, instead of the SDK default
// client (no timeout, redirects followed with the credentialed request, inflated body unbounded).
//
// option.WithHTTPClient REPLACES the SDK's authenticated transport, so a bare client would send
// no credentials: htransport.NewTransport layers the Application Default Credentials (OAuth2
// bearer token, user agent, quota project) named by authOpts on top of base, and that
// authenticated transport is what the client carries. The credential lookup and token refresh
// keep using the auth library's own HTTP client (the metadata server, the OAuth2 token endpoint);
// only the API calls go through base.
func GoogleAPIHTTPClient(ctx context.Context, base http.RoundTripper, timeout time.Duration, authOpts ...option.ClientOption) (*http.Client, error) {
	authed, err := htransport.NewTransport(ctx, base, authOpts...)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: authed, Timeout: timeout, CheckRedirect: refuseRedirect}, nil
}
