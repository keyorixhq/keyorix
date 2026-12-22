// gcp.go — the GCP dynamic-secret backend (ADR-035, cloud-IAM): mints a short-lived
// OAuth2 access token for a service account via the IAM Credentials API
// (generateAccessToken). Like AWS STS these are ephemeral — Google enforces the
// expiry and the token cannot be revoked or renewed, so Revoke is a no-op and Renew
// is refused (issue a fresh lease).
//
// #97 residual (investigated, not fixed here): this backend calls
// iamcredentials.projects.serviceAccounts.generateAccessToken, which mints a
// short-lived OAuth2 access token (not a downloadable/long-lived service-account
// KEY). Google's IAM Credentials API documentation is explicit that tokens minted
// this way cannot be revoked before their natural expiry — there is no
// provider-side "kill this specific generateAccessToken token" call, unlike a
// service-account key (which CAN be deleted for immediate effect, but this
// backend never creates one — see Issue below). Revoke remains a documented
// no-op; RevokeInvalidatesCredential always returns false.
//
// The encrypted "admin DSN" carries this backend's JSON config:
//
//	{"service_account":"sa@project.iam.gserviceaccount.com",
//	 "scopes":["https://www.googleapis.com/auth/cloud-platform"],
//	 "lifetime_seconds":3600}
//
// service_account is required; scopes defaults to cloud-platform; lifetime defaults
// to the lease TTL. Caller credentials come from Application Default Credentials
// (GOOGLE_APPLICATION_CREDENTIALS / workload identity) — never from Keyorix config —
// and that ADC identity must hold roles/iam.serviceAccountTokenCreator on the target
// service account. This file is the only place the GCP IAM-credentials SDK is used.
//
// A nogcp build (see gcp_nogcp.go, ADR-109 step 6) compiles this file out
// entirely, dropping google.golang.org/api/iamcredentials from the binary.
//
//go:build !nogcp

package dynamic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	iamcredentials "google.golang.org/api/iamcredentials/v1"
	"google.golang.org/api/option"

	"github.com/keyorixhq/keyorix/internal/connect"
)

const gcpDefaultScope = "https://www.googleapis.com/auth/cloud-platform"

// gcpHTTPTimeout bounds every IAM Credentials call end to end (headers and body), like the
// gcp-service-account rotation executor's. A variable only so a test can shorten it; nothing
// else assigns it.
var gcpHTTPTimeout = 30 * time.Second

// gcpTokenMinter is the slice of GCP the engine uses — an interface seam so the
// engine is unit-tested with a fake and the SDK stays contained here.
type gcpTokenMinter interface {
	mintAccessToken(ctx context.Context, serviceAccount string, scopes []string, lifetime time.Duration) (token string, expiry time.Time, err error)
}

// GCPEngine mints short-lived GCP service-account access tokens.
type GCPEngine struct {
	minter gcpTokenMinter // nil uses the real IAM Credentials client
	// test is the zero value in production; see gcpTestEndpoint.
	test gcpTestEndpoint
}

func (e *GCPEngine) BackendType() string        { return "gcp" }
func (e *GCPEngine) SupportsNativeExpiry() bool { return true } // Google enforces the token TTL
func (e *GCPEngine) IsEphemeralBackend() bool   { return true }

type gcpConfig struct {
	ServiceAccount  string   `json:"service_account"`
	Scopes          []string `json:"scopes,omitempty"`
	LifetimeSeconds int      `json:"lifetime_seconds,omitempty"`
}

// Issue mints an access token for the configured service account. roleName is a
// label only — there is nothing to drop on revoke.
func (e *GCPEngine) Issue(ctx context.Context, adminDSN, _ string, ttl time.Duration) (Credential, string, error) {
	var cfg gcpConfig
	if err := json.Unmarshal([]byte(adminDSN), &cfg); err != nil {
		return Credential{}, "", fmt.Errorf("gcp: config must be JSON ({\"service_account\":...}): %w", err)
	}
	if strings.TrimSpace(cfg.ServiceAccount) == "" {
		return Credential{}, "", fmt.Errorf("gcp: service_account is required")
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{gcpDefaultScope}
	}
	lifetime := ttl
	if cfg.LifetimeSeconds > 0 {
		lifetime = time.Duration(cfg.LifetimeSeconds) * time.Second
	}

	minter := e.minter
	if minter == nil {
		m, err := newRealGCPMinter(ctx, connect.HardenedTransport(), e.test)
		if err != nil {
			return Credential{}, "", err
		}
		minter = m
	}
	token, expiry, err := minter.mintAccessToken(ctx, cfg.ServiceAccount, scopes, lifetime)
	if err != nil {
		return Credential{}, "", fmt.Errorf("gcp: generate access token: %w", err)
	}
	if strings.TrimSpace(token) == "" {
		return Credential{}, "", fmt.Errorf("gcp: generate access token returned no token")
	}

	suffix, err := randString(12)
	if err != nil {
		return Credential{}, "", err
	}
	fields := map[string]string{"access_token": token, "service_account": cfg.ServiceAccount}
	if !expiry.IsZero() {
		fields["expiration"] = expiry.UTC().Format(time.RFC3339)
	}
	return Credential{Fields: fields}, "keyorix-dyn-" + suffix, nil
}

// Revoke is a no-op: GCP access tokens self-expire and cannot be invalidated early
// (see the file header for the specific mechanism investigated and rejected).
func (e *GCPEngine) Revoke(_ context.Context, _, _ string) error { return nil }

// RevokeInvalidatesCredential is always false: see the file header.
func (e *GCPEngine) RevokeInvalidatesCredential(_ string) bool { return false }

// Renew is refused: a GCP token's lifetime is fixed at issue. core.RenewLease guards
// on IsEphemeralBackend before reaching here; this is a defensive backstop.
func (e *GCPEngine) Renew(_ context.Context, _, _ string, _ time.Time) error {
	return fmt.Errorf("gcp: access tokens are not renewable; issue a new lease instead")
}

// realGCPMinter calls the GCP IAM Credentials API via Application Default Credentials.
type realGCPMinter struct{ svc *iamcredentials.Service }

// newRealGCPMinter builds the IAM Credentials service over base with the shared Google REST
// client (connect.GoogleAPIHTTPClient: Google credentials layered over base, a timeout, no
// redirects), not the SDK default client, which had no timeout, followed redirects with the
// credentialed request and inflated a reply without a limit. The reply is a freshly minted
// access token.
func newRealGCPMinter(ctx context.Context, base http.RoundTripper, test gcpTestEndpoint) (*realGCPMinter, error) {
	authOpts := []option.ClientOption{option.WithScopes(iamcredentials.CloudPlatformScope)}
	svcOpts := []option.ClientOption{}
	if test.tokenSource != nil {
		authOpts = append(authOpts, option.WithTokenSource(test.tokenSource))
	}
	if test.endpoint != "" {
		svcOpts = append(svcOpts, option.WithEndpoint(test.endpoint))
	}
	hc, err := connect.GoogleAPIHTTPClient(ctx, base, gcpHTTPTimeout, authOpts...)
	if err != nil {
		return nil, fmt.Errorf("gcp: create IAM credentials client (check ADC): %w", err)
	}
	svc, err := iamcredentials.NewService(ctx, append(svcOpts, option.WithHTTPClient(hc))...)
	if err != nil {
		return nil, fmt.Errorf("gcp: create IAM credentials client (check ADC): %w", err)
	}
	return &realGCPMinter{svc: svc}, nil
}

// gcpTestEndpoint is the zero value in production. Tests set it to aim the real client at an
// httptest IAM Credentials endpoint with a fixed token source; the transport stays the hardened one.
type gcpTestEndpoint struct {
	endpoint    string
	tokenSource oauth2.TokenSource
}

func (m *realGCPMinter) mintAccessToken(ctx context.Context, serviceAccount string, scopes []string, lifetime time.Duration) (string, time.Time, error) {
	name := "projects/-/serviceAccounts/" + serviceAccount
	req := &iamcredentials.GenerateAccessTokenRequest{Scope: scopes}
	if lifetime > 0 {
		req.Lifetime = fmt.Sprintf("%ds", int(lifetime.Seconds()))
	}
	resp, err := m.svc.Projects.ServiceAccounts.GenerateAccessToken(name, req).Context(ctx).Do()
	if err != nil {
		return "", time.Time{}, err
	}
	var expiry time.Time
	if resp.ExpireTime != "" {
		expiry, _ = time.Parse(time.RFC3339, resp.ExpireTime)
	}
	return resp.AccessToken, expiry, nil
}

func init() {
	registerCloudEngine("gcp", func() (CredentialEngine, error) { return &GCPEngine{}, nil })
}
