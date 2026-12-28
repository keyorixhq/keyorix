// Package awstransport is the one place Keyorix builds the HTTP client and
// transport its AWS SDK clients use (Secrets Manager connector, aws-iam
// rotation, AWS KMS key provider, aws-sts dynamic secrets, S3 evidence sink,
// and the credential lookups LoadDefaultConfig makes for each of them).
//
// It starts from the SDK's own default (awshttp.NewBuildableClient), so the
// SDK's timeouts and pool sizes still apply, and changes one thing: the TLS
// key-exchange group list is left to Go. aws-sdk-go-v2 narrows the TLS
// CurvePreferences to P-256, P-384 and P-521 when Go's FIPS 140-3 mode is on
// (DefaultHTTPTransportTLSCurvePreferencesFIPS), which drops the hybrid
// post-quantum group X25519MLKEM768. Go's crypto/tls already restricts its
// defaults to FIPS-approved groups in that mode (allowedCurvePreferencesFIPS:
// X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, P-256,
// P-384, P-521; plain X25519 is not offered), so clearing the SDK's list keeps
// the client FIPS-conformant and restores the hybrid. See
// docs/post-quantum-transport.md and ADR-143.
package awstransport

import (
	"net/http"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// HTTPClient returns the SDK's default BuildableClient with Go's TLS
// key-exchange defaults restored. Each call returns an independent client.
func HTTPClient() *awshttp.BuildableClient {
	return awshttp.NewBuildableClient().WithTransportOptions(useGoKeyExchangeDefaults)
}

// Transport returns a new *http.Transport equal to the one HTTPClient uses, for
// callers that wrap it in their own RoundTripper (internal/connect).
func Transport() *http.Transport {
	return HTTPClient().GetTransport()
}

// LoadOption makes awsconfig.LoadDefaultConfig use HTTPClient, so the
// credential providers it builds (STS web identity, SSO, IMDS) and every
// service client created from that config share the same TLS settings.
func LoadOption() func(*awsconfig.LoadOptions) error {
	return awsconfig.WithHTTPClient(HTTPClient())
}

// useGoKeyExchangeDefaults clears the SDK's group list. A nil list means Go's
// own defaults, which is what the repo-wide guard
// TestPQTransport_NothingNarrowsTheKeyExchange_RepoWide protects; clearing is
// the only CurvePreferences assignment it accepts.
func useGoKeyExchangeDefaults(tr *http.Transport) {
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig.CurvePreferences = nil
	}
}
