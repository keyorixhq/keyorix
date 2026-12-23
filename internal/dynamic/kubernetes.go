// kubernetes.go — the Kubernetes dynamic-secret backend (ADR-035, cloud-IAM): mints a
// short-lived ServiceAccount token via the Kubernetes TokenRequest API
// (POST …/serviceaccounts/{sa}/token). Like AWS STS and GCP these are ephemeral —
// Kubernetes enforces the token's expiry, so Renew is refused (issue a fresh lease
// instead) — but unlike AWS/Azure/GCP, Revoke is NOT always a no-op here (#97
// residual, investigated):
//
// Kubernetes TokenRequest tokens can be bound to a live Kubernetes object via
// spec.boundObjectRef (this is exactly the documented mechanism `kubectl create
// token --bound-object-kind=Secret` uses, and how kubelet's projected-volume
// tokens are bound to their Pod). The API server's ServiceAccount token
// authenticator checks the bound object's live existence + UID on EVERY request,
// independent of the token's own exp claim — so deleting the bound object
// invalidates the token immediately, before its natural expiry.
//
// This is opt-in per config ("revocable":true — see below), OFF by default, for
// two reasons: (1) it requires the calling identity to also hold create/delete on
// `secrets` in the target namespace, on top of the `create` on
// `serviceaccounts/token` every config already needs — a real permission
// expansion that must be a deliberate operator choice, not a silent new
// requirement for every existing deployment; (2) the bound object is scoped to
// THIS ONE lease (a dedicated, empty per-lease Secret named after the lease's
// role label), so revoking it has no blast radius on other leases or on the
// ServiceAccount itself — unlike AWS/Azure's only revocation workarounds, which
// would deny/invalidate every concurrent session on the shared role/identity
// (see awssts.go / azure.go for why those remain no-ops).
//
// The encrypted "admin DSN" carries this backend's JSON config:
//
//	{"namespace":"default","service_account":"my-app",
//	 "audiences":["https://my-service"],   // optional; omit for the API-server audience
//	 "revocable":true,                     // optional; see header above (default false)
//	 "api_server":"https://10.0.0.1:443",  // optional; omit to use in-cluster config
//	 "ca_cert":"<PEM>","token":"<bearer>"} // required when api_server is set
//
// namespace + service_account are required. When api_server is omitted the engine uses
// the standard in-cluster configuration (KUBERNETES_SERVICE_HOST/PORT + the mounted
// service-account token and CA) — so no credentials live in Keyorix config when the
// server runs in the cluster. The identity making the call (in-cluster SA or the
// configured token) must hold `create` on the `serviceaccounts/token` subresource for
// the target ServiceAccount, plus `create`+`delete` on `secrets` in the namespace when
// revocable is true. To stay dependency-free (no client-go) every call is a small REST
// request over net/http, mirroring the Kubernetes sync agent's REST sink.
//
// Kubernetes is a legitimate air-gapped (on-prem cluster) integration (ADR-109 step
// 6 decision) and stays registered in the noaws,noazure,nogcp profile. The nok8s tag
// below exists for completeness — an unsupported combination must still compile —
// not because AIR-GAPPED excludes it. This file has no cloud SDK dependency to drop
// (see the doc note above), so nok8s only removes this backend's registration.
//
//go:build !nok8s

package dynamic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/internal/netutil"
)

const (
	bearerPrefix = "Bearer "
	mimeJSON     = "application/json"
)

// maxK8sAPIResponseBytes caps how much of a Kubernetes API server response
// body this backend will read into memory before decoding. Both call sites
// that use it decode a single Kubernetes API object (a TokenRequest result or
// a created Secret's metadata) — normally tiny — but the cap is kept generous
// rather than tuned tight, since the API server is a semi-trusted but still
// network-reachable peer whose response size this client does not otherwise
// control. This bounds a misbehaving or compromised API server from
// exhausting client memory via an unbounded json.Decode of resp.Body.
const maxK8sAPIResponseBytes = 5 << 20 // 5MB

// k8sMinExpirationSeconds is the Kubernetes TokenRequest minimum (10 minutes); the
// API server silently bumps anything lower, so we floor it for an honest lease TTL.
const k8sMinExpirationSeconds = 600

// Variables, not constants, so a test can point the in-cluster path at temp files.
var (
	k8sSATokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token" // #nosec G101 -- well-known path, not a credential
	k8sSACAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// boundObjectRef identifies the per-lease Secret a revocable token's
// spec.boundObjectRef points to (see the file header).
type boundObjectRef struct {
	Name string
	UID  string
}

// k8sTokenMinter is the slice of Kubernetes the engine uses — an interface seam so the
// engine is unit-tested with a fake and the REST/TLS plumbing stays contained here.
type k8sTokenMinter interface {
	mintToken(ctx context.Context, namespace, serviceAccount string, audiences []string, expiration time.Duration, bound *boundObjectRef) (token string, expiry time.Time, err error)
	// createBoundSecret creates an empty, per-lease Secret used only as a
	// TokenRequest boundObjectRef target, returning its UID. Only called when the
	// lease's config sets "revocable":true.
	createBoundSecret(ctx context.Context, namespace, name string) (uid string, err error)
	// deleteBoundSecret deletes the Secret created by createBoundSecret,
	// immediately invalidating any token bound to it. Idempotent: deleting an
	// already-gone Secret is not an error.
	deleteBoundSecret(ctx context.Context, namespace, name string) error
}

// KubernetesEngine mints short-lived ServiceAccount tokens via the TokenRequest API.
type KubernetesEngine struct {
	minter k8sTokenMinter // nil uses the real REST minter built from the config

	// allowPrivateNetwork mirrors dynamic_secrets.allow_private_network_targets
	// (set by New). When false, an explicit api_server is re-validated at every
	// dial, so a hostname that resolved public at registration cannot be
	// rebound to a private address later. In-cluster mode is exempt.
	allowPrivateNetwork bool
}

func (e *KubernetesEngine) setAllowPrivateNetwork(allow bool) { e.allowPrivateNetwork = allow }

func (e *KubernetesEngine) BackendType() string        { return "kubernetes" }
func (e *KubernetesEngine) SupportsNativeExpiry() bool { return true } // Kubernetes enforces the token TTL
func (e *KubernetesEngine) IsEphemeralBackend() bool   { return true }

type k8sConfig struct {
	Namespace      string   `json:"namespace"`
	ServiceAccount string   `json:"service_account"`
	Audiences      []string `json:"audiences,omitempty"`
	// AllowedNamespaces, when non-empty, restricts which namespaces a lease may
	// target (DYN-004). If empty, any namespace in the cluster is permitted.
	AllowedNamespaces []string `json:"allowed_namespaces,omitempty"`
	// Revocable opts this config into bound-token revocation (see the file
	// header): Issue creates a dedicated per-lease Secret and binds the token to
	// it, so Revoke can delete that Secret to invalidate the token early. Default
	// false preserves the original no-op behavior and requires no extra RBAC.
	Revocable bool   `json:"revocable,omitempty"`
	APIServer string `json:"api_server,omitempty"`
	CACert    string `json:"ca_cert,omitempty"`
	Token     string `json:"token,omitempty"`
}

func validateK8sCfg(cfg k8sConfig) error {
	if strings.TrimSpace(cfg.Namespace) == "" {
		return fmt.Errorf("kubernetes: namespace is required")
	}
	if strings.TrimSpace(cfg.ServiceAccount) == "" {
		return fmt.Errorf("kubernetes: service_account is required")
	}
	return nil
}

func k8sCredentialFields(cfg k8sConfig, token string, expiry time.Time) map[string]string {
	fields := map[string]string{
		"token":           token,
		"namespace":       cfg.Namespace,
		"service_account": cfg.ServiceAccount,
	}
	if !expiry.IsZero() {
		fields["expiration"] = expiry.UTC().Format(time.RFC3339)
	}
	return fields
}

// Issue mints a token for the configured ServiceAccount. roleName is the lease
// label; when Revocable is set it is also the name of the per-lease bound Secret
// created below (needed by Revoke to find and delete it later). creationTemplate
// is unused.
func (e *KubernetesEngine) Issue(ctx context.Context, adminDSN, _ string, ttl time.Duration) (Credential, string, error) {
	var cfg k8sConfig
	if err := json.Unmarshal([]byte(adminDSN), &cfg); err != nil {
		return Credential{}, "", fmt.Errorf("kubernetes: config must be JSON ({\"namespace\":...,\"service_account\":...}): %w", err)
	}
	if err := validateK8sCfg(cfg); err != nil {
		return Credential{}, "", err
	}
	if len(cfg.AllowedNamespaces) > 0 && !slices.Contains(cfg.AllowedNamespaces, cfg.Namespace) {
		return Credential{}, "", fmt.Errorf("kubernetes: namespace %q is not in the allowed_namespaces list", cfg.Namespace)
	}

	// K8s rejects/bumps anything lower than the minimum expiration.
	expiration := max(ttl, k8sMinExpirationSeconds*time.Second)

	minter := e.minter
	if minter == nil {
		m, err := newRealK8sMinterWith(cfg, e.allowPrivateNetwork)
		if err != nil {
			return Credential{}, "", err
		}
		minter = m
	}

	// Generated up front (rather than after minting) so it can double as the
	// per-lease bound Secret's name when revocable is set.
	suffix, err := randString(12)
	if err != nil {
		return Credential{}, "", err
	}
	label := "keyorix-dyn-" + suffix

	var bound *boundObjectRef
	if cfg.Revocable {
		uid, err := minter.createBoundSecret(ctx, cfg.Namespace, label)
		if errors.Is(err, errBoundSecretMaybeCreated) {
			return Credential{}, "", cleanupMaybeCreatedBoundSecret(ctx, minter, cfg.Namespace, label, err)
		}
		if err != nil {
			return Credential{}, "", fmt.Errorf("kubernetes: create bound secret for revocation: %w", err)
		}
		bound = &boundObjectRef{Name: label, UID: uid}
	}

	token, expiry, err := minter.mintToken(ctx, cfg.Namespace, cfg.ServiceAccount, cfg.Audiences, expiration, bound)
	if err != nil {
		if bound != nil {
			// The TokenRequest failed after the Secret was created: delete it on a fresh
			// context (the caller's may be the reason it failed) rather than leave an
			// orphaned bound object nothing was ever minted against.
			if derr := deleteBoundSecretDetached(ctx, minter, cfg.Namespace, bound.Name); derr != nil {
				log.Printf("kubernetes: bound Secret %s/%s was created but the token request failed and the Secret could not be deleted; delete it manually: %s",
					cfg.Namespace, bound.Name, SanitizeErrorMessage(derr))
				return Credential{}, "", fmt.Errorf("kubernetes: request token: %w; Secret %s/%s may exist and could not be deleted (delete it manually): %w",
					err, cfg.Namespace, bound.Name, derr)
			}
		}
		return Credential{}, "", fmt.Errorf("kubernetes: request token: %w", err)
	}

	return Credential{Fields: k8sCredentialFields(cfg, token, expiry)}, label, nil
}

// k8sBoundSecretCleanupTimeout bounds the delete of a bound Secret whose create reply was lost.
const k8sBoundSecretCleanupTimeout = 10 * time.Second

// errBoundSecretMaybeCreated marks a createBoundSecret failure after which the Secret may exist
// on the cluster: the request was sent and the answer was a 2xx that could not be read, or never
// arrived (#5790), or a 504 Gateway Timeout, which Kubernetes documents as "the request may still
// be processing". A definite refusal (401/403, 409 AlreadyExists, any other non-2xx, a refused
// redirect, a request that never left) does not carry it.
var errBoundSecretMaybeCreated = errors.New("the Secret may have been created")

// deleteBoundSecretDetached deletes a bound Secret by the name Issue generated, on a fresh
// context: the caller's may already be cancelled.
func deleteBoundSecretDetached(ctx context.Context, minter k8sTokenMinter, namespace, name string) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), k8sBoundSecretCleanupTimeout)
	defer cancel()
	return minter.deleteBoundSecret(dctx, namespace, name)
}

// cleanupMaybeCreatedBoundSecret deletes, by the name Issue generated, a bound Secret whose create
// outcome is unknown, on a fresh context: the caller's may already be cancelled. The name is
// random per lease, so the Secret cannot be someone else's. If the delete fails, the error and
// the log name namespace and Secret so an operator can remove it; no token exists yet.
func cleanupMaybeCreatedBoundSecret(ctx context.Context, minter k8sTokenMinter, namespace, name string, cerr error) error {
	if derr := deleteBoundSecretDetached(ctx, minter, namespace, name); derr != nil {
		log.Printf("kubernetes: bound Secret %s/%s may exist after an unreadable create reply and could not be deleted; delete it manually: %s",
			namespace, name, SanitizeErrorMessage(derr))
		return fmt.Errorf("kubernetes: create bound secret for revocation: %w; Secret %s/%s may exist and could not be deleted (delete it manually): %w",
			cerr, namespace, name, derr)
	}
	return fmt.Errorf("kubernetes: create bound secret for revocation: %w (Secret %s/%s deleted)", cerr, namespace, name)
}

// Revoke is a no-op unless the lease's config set "revocable":true, in which case
// roleName is also the name of the per-lease Secret created at Issue and bound
// into the token's spec.boundObjectRef — deleting it here immediately invalidates
// the token (see the file header for why this is safe: it is scoped to this one
// lease). Deleting an already-gone Secret is treated as success, so a retried or
// double revoke doesn't fail.
func (e *KubernetesEngine) Revoke(ctx context.Context, adminDSN, roleName string) error {
	var cfg k8sConfig
	if err := json.Unmarshal([]byte(adminDSN), &cfg); err != nil {
		return fmt.Errorf("kubernetes: config must be JSON ({\"namespace\":...,\"service_account\":...}): %w", err)
	}
	if !cfg.Revocable {
		return nil // no bound object was created for this lease — self-expiring, nothing to drop
	}

	minter := e.minter
	if minter == nil {
		m, err := newRealK8sMinterWith(cfg, e.allowPrivateNetwork)
		if err != nil {
			return err
		}
		minter = m
	}
	if err := minter.deleteBoundSecret(ctx, cfg.Namespace, roleName); err != nil {
		return fmt.Errorf("kubernetes: delete bound secret %s/%s: %w", cfg.Namespace, roleName, err)
	}
	return nil
}

// RevokeInvalidatesCredential reports whether this lease's config opted into
// bound-token revocation ("revocable":true — see the file header). A malformed
// adminDSN fails closed to false: understating a genuine revoke (rare — Issue
// would already have failed on the same malformed config) is far safer than an
// audit trail overclaiming that a credential was killed when it wasn't.
func (e *KubernetesEngine) RevokeInvalidatesCredential(adminDSN string) bool {
	var cfg k8sConfig
	if err := json.Unmarshal([]byte(adminDSN), &cfg); err != nil {
		return false
	}
	return cfg.Revocable
}

// Renew is refused: a token's lifetime is fixed at issue. core.RenewLease guards on
// IsEphemeralBackend before reaching here; this is a defensive backstop.
func (e *KubernetesEngine) Renew(_ context.Context, _, _ string, _ time.Time) error {
	return fmt.Errorf("kubernetes: tokens are not renewable; issue a new lease instead")
}

// realK8sMinter calls the TokenRequest API over net/http, authenticating with either an
// explicitly-configured api_server/token/ca or the in-cluster service-account config.
type realK8sMinter struct {
	host  string // e.g. https://10.0.0.1:443
	token string // bearer token for the TokenRequest call
	hc    *http.Client
}

// newRealK8sMinter builds the REST minter with the dial-time guard on (the
// default policy). Production code goes through newRealK8sMinterWith with the
// engine's allowPrivateNetwork.
func newRealK8sMinter(cfg k8sConfig) (*realK8sMinter, error) {
	return newRealK8sMinterWith(cfg, false)
}

func newRealK8sMinterWith(cfg k8sConfig, allowPrivateNetwork bool) (*realK8sMinter, error) {
	var host, token string
	var caPEM []byte

	if strings.TrimSpace(cfg.APIServer) != "" {
		// Out-of-cluster: everything comes from the config. A CA is required — we never
		// skip TLS verification (an unverified API server could hand back any token).
		host = strings.TrimRight(cfg.APIServer, "/")
		token = strings.TrimSpace(cfg.Token)
		if token == "" {
			return nil, fmt.Errorf("kubernetes: token is required when api_server is set")
		}
		if strings.TrimSpace(cfg.CACert) == "" {
			return nil, fmt.Errorf("kubernetes: ca_cert is required when api_server is set")
		}
		caPEM = []byte(cfg.CACert)
	} else {
		// In-cluster: the standard env + mounted service-account token and CA.
		h, p := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if h == "" || p == "" {
			return nil, fmt.Errorf("kubernetes: not in-cluster and no api_server set (KUBERNETES_SERVICE_HOST/PORT unset)")
		}
		host = "https://" + net.JoinHostPort(h, p)
		tb, err := os.ReadFile(k8sSATokenPath) // #nosec G304 -- well-known in-cluster path
		if err != nil {
			return nil, fmt.Errorf("kubernetes: read in-cluster token: %w", err)
		}
		token = strings.TrimSpace(string(tb))
		caPEM, err = os.ReadFile(k8sSACAPath) // #nosec G304 -- well-known in-cluster path
		if err != nil {
			return nil, fmt.Errorf("kubernetes: read in-cluster CA: %w", err)
		}
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("kubernetes: no certificates in ca bundle")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	// An explicit api_server is supplied by a project admin. The host check core
	// re-runs on every issue and revoke resolves the name separately from this
	// transport's own lookup, so a rebound name could differ in between;
	// re-validate the resolved address at every dial, as the other dynamic
	// engines do, so DNS rebinding cannot reach a private or link-local address
	// the operator disallowed. In-cluster mode targets the
	// pod network from the pod's own environment and is not admin-controlled.
	if strings.TrimSpace(cfg.APIServer) != "" && !allowPrivateNetwork {
		tr.DialContext = netutil.Dialer{Disallow: netutil.IsPrivateOrLinkLocal, Resolve: dialResolve}.DialContext
	}
	m := &realK8sMinter{
		host:  host,
		token: token,
		hc: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     tr,
			CheckRedirect: refuseRedirect,
		},
	}
	if err := validateAPIServerHost(m.host); err != nil {
		return nil, err
	}
	return m, nil
}

// validateAPIServerHost checks that the resolved Kubernetes API server host is a
// well-formed absolute https URL. Both code paths that set it (an operator-configured
// api_server, or the in-cluster KUBERNETES_SERVICE_HOST/PORT env vars) always
// produce https — this only rejects a malformed or non-HTTPS destination reaching
// the TokenRequest/Secret client.
func validateAPIServerHost(host string) error {
	u, err := url.Parse(host)
	if err != nil {
		return fmt.Errorf("kubernetes: invalid api_server %q: %w", netutil.RedactURLHost(host), netutil.RedactErrorURLs(err))
	}
	if u.Scheme != "https" {
		return fmt.Errorf("kubernetes: api_server %q must use https", netutil.RedactURLHost(host))
	}
	if u.Host == "" {
		return fmt.Errorf("kubernetes: api_server %q is missing a host", netutil.RedactURLHost(host))
	}
	return nil
}

// refuseRedirect stops the TokenRequest/Secret-create/Secret-delete client from
// following any redirect: without this, a 3xx response from the configured API
// server (validated at config-write time, but not re-checked per request) could
// bounce the bearer-token-bearing request to an internal host (e.g. cloud IMDS)
// at request time (CWE-918).
func refuseRedirect(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("kubernetes: refusing to follow redirect to %q", netutil.RedactURLHost(req.URL.String()))
}

// isK8sSuccess reports whether an API server status code is a 2xx. A 3xx that
// reaches the caller (the client refuses to follow redirects, so this is a
// redirect without a usable Location) is not a success.
func isK8sSuccess(code int) bool { return code >= 200 && code < 300 }

// drainAndClose discards any unread response body before closing it, so the
// underlying connection can be returned to net/http's keep-alive pool instead
// of being torn down. Every realK8sMinter method below used to defer a bare
// resp.Body.Close() and then return without reading the body on several
// branches (the 401/403/>=400 error branches, and deleteBoundSecret's success
// branch) — this closes the gap for all of them in one place.
func drainAndClose(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxK8sAPIResponseBytes))
	_ = resp.Body.Close()
}

func (m *realK8sMinter) mintToken(ctx context.Context, namespace, serviceAccount string, audiences []string, expiration time.Duration, bound *boundObjectRef) (string, time.Time, error) {
	expSeconds := int64(expiration.Seconds())
	spec := map[string]any{
		"expirationSeconds": expSeconds,
	}
	if len(audiences) > 0 {
		spec["audiences"] = audiences
	}
	if bound != nil {
		// Binds the token's validity to this Secret's live existence + UID (see
		// the file header) — this is what makes Revoke's delete an immediate,
		// real invalidation instead of local bookkeeping.
		spec["boundObjectRef"] = map[string]any{
			"kind":       "Secret",
			"apiVersion": "v1",
			"name":       bound.Name,
			"uid":        bound.UID,
		}
	}
	reqBody := map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec":       spec,
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal TokenRequest: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/serviceaccounts/%s/token",
		m.host, pathSegment(namespace), pathSegment(serviceAccount))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw)) // #nosec G107 -- host is operator-configured/in-cluster
	if err != nil {
		return "", time.Time{}, fmt.Errorf("build request: %w", netutil.RedactErrorURLs(err))
	}
	req.Header.Set("Authorization", bearerPrefix+m.token)
	req.Header.Set("Content-Type", mimeJSON)
	req.Header.Set("Accept", mimeJSON)

	resp, err := m.hc.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("request failed: %w", netutil.SafeTransportError(err))
	}
	defer drainAndClose(resp)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", time.Time{}, fmt.Errorf("not authorized (HTTP %d) — the caller needs create on serviceaccounts/token for %s/%s", resp.StatusCode, namespace, serviceAccount)
	}
	if !isK8sSuccess(resp.StatusCode) {
		return "", time.Time{}, fmt.Errorf("TokenRequest returned HTTP %d", resp.StatusCode)
	}

	var out struct {
		Status struct {
			Token               string `json:"token"`
			ExpirationTimestamp string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxK8sAPIResponseBytes)).Decode(&out); err != nil {
		return "", time.Time{}, fmt.Errorf("decode TokenRequest response: %s", netutil.TextMalformedJSON)
	}
	if out.Status.Token == "" {
		return "", time.Time{}, fmt.Errorf("TokenRequest returned no token")
	}
	// A credential without a usable expiry would look non-expiring downstream, so
	// a missing, unparsable or already-past expirationTimestamp is an error.
	expiry, err := time.Parse(time.RFC3339, out.Status.ExpirationTimestamp)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("TokenRequest returned a missing or invalid expirationTimestamp")
	}
	if !expiry.After(time.Now()) {
		return "", time.Time{}, fmt.Errorf("TokenRequest returned an expirationTimestamp in the past")
	}
	return out.Status.Token, expiry, nil
}

// createBoundSecret creates an empty, labeled Secret used only as a TokenRequest
// boundObjectRef target (see the file header), returning its UID so it can be
// embedded in that boundObjectRef.
func (m *realK8sMinter) createBoundSecret(ctx context.Context, namespace, name string) (string, error) {
	reqBody := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name": name,
			"labels": map[string]any{
				"app.kubernetes.io/managed-by": "keyorix",
				"keyorix.io/purpose":           "dynamic-secret-token-binding",
			},
		},
		"type": "Opaque",
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("marshal Secret: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", m.host, pathSegment(namespace))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw)) // #nosec G107 -- host is operator-configured/in-cluster
	if err != nil {
		return "", fmt.Errorf("build request: %w", netutil.RedactErrorURLs(err))
	}
	req.Header.Set("Authorization", bearerPrefix+m.token)
	req.Header.Set("Content-Type", mimeJSON)
	req.Header.Set("Accept", mimeJSON)

	// wrote records that the request left in full, so a transport error after it is ambiguous
	// (the API server may have created the Secret) and one before it is a definite failure.
	var wrote atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(i httptrace.WroteRequestInfo) { wrote.Store(i.Err == nil) },
	}))
	resp, err := m.hc.Do(req)
	if err != nil {
		// A response with an error is a refused redirect: the server answered 3xx, no create.
		if resp == nil && wrote.Load() {
			return "", fmt.Errorf("request failed after it was sent: %w: %w", netutil.SafeTransportError(err), errBoundSecretMaybeCreated)
		}
		return "", fmt.Errorf("request failed: %w", netutil.SafeTransportError(err))
	}
	defer drainAndClose(resp)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("not authorized (HTTP %d) — the caller needs create on secrets in %s (required when revocable is true)", resp.StatusCode, namespace)
	}
	if resp.StatusCode == http.StatusGatewayTimeout {
		// The API server gave up waiting, but the create may still be processed.
		return "", fmt.Errorf("create Secret returned HTTP %d: %w", resp.StatusCode, errBoundSecretMaybeCreated)
	}
	if !isK8sSuccess(resp.StatusCode) {
		return "", fmt.Errorf("create Secret returned HTTP %d", resp.StatusCode)
	}

	// From here the API server answered 2xx: the Secret exists, so an unreadable reply is
	// errBoundSecretMaybeCreated and Issue deletes it.
	var out struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxK8sAPIResponseBytes)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode Secret response: %s: %w", netutil.TextMalformedJSON, errBoundSecretMaybeCreated)
	}
	if out.Metadata.UID == "" {
		return "", fmt.Errorf("create Secret returned no uid: %w", errBoundSecretMaybeCreated)
	}
	return out.Metadata.UID, nil
}

// deleteBoundSecret deletes the Secret created by createBoundSecret, immediately
// invalidating any token bound to it. A 404 is treated as success so Revoke stays
// idempotent (a retried, or already-cleaned-up, revoke must not fail) ONLY when the
// 404 carries the API server's own NotFound Status object (isK8sNotFoundStatus) AND is
// confirmed as the real API's answer (confirmNotFound). A 404 that is bare or cannot be
// confirmed (a proxy, an ingress, the wrong host, another resource) is an
// ErrRevokeUnconfirmed error: the lease stays unrevoked and the revoke is retried,
// because the bound token may still work.
func (m *realK8sMinter) deleteBoundSecret(ctx context.Context, namespace, name string) error {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", m.host, pathSegment(namespace), pathSegment(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil) // #nosec G107 -- host is operator-configured/in-cluster
	if err != nil {
		return fmt.Errorf("build request: %w", netutil.RedactErrorURLs(err))
	}
	req.Header.Set("Authorization", bearerPrefix+m.token)
	req.Header.Set("Accept", mimeJSON)

	resp, err := m.hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", netutil.SafeTransportError(err))
	}
	defer drainAndClose(resp)
	if resp.StatusCode == http.StatusNotFound {
		// A 404 (even one carrying a NotFound Status body) is not yet a confirmed
		// revocation: a proxy or the wrong host can answer it while the bound token
		// still works. Confirm it comes from the real API (issue #5597).
		if isK8sNotFoundStatus(resp.Body) && m.confirmNotFound(ctx, namespace, name) {
			return nil // the API server says the Secret is gone — revoke is idempotent
		}
		return fmt.Errorf("delete Secret answered HTTP 404 that could not be confirmed as coming from the API server's NotFound answer: %w", ErrRevokeUnconfirmed)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("not authorized (HTTP %d) — the caller needs delete on secrets in %s (required when revocable is true)", resp.StatusCode, namespace)
	}
	if !isK8sSuccess(resp.StatusCode) {
		return fmt.Errorf("delete Secret returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// confirmNotFound reports whether a 404 answer to the bound-Secret DELETE came from
// the real API server: either a GET of the same Secret also answers 404 with a
// Kubernetes Status object whose reason is NotFound, or, only when that GET is denied
// (401/403: the caller may lack get on Secrets), a GET /version on the same host
// answers like an API server (/version is public information). Any other outcome,
// including a transport error or a GET 404 without the Status (which says the path is
// not served by the API), is "not confirmed"; the caller leaves the lease unrevoked. A
// Secret that the GET still finds is never confirmed. A body can still be forged by a
// peer with a valid TLS identity that answers all of these; this closes a proxy or
// wrong host, not a malicious API server.
func (m *realK8sMinter) confirmNotFound(ctx context.Context, namespace, name string) bool {
	secretURL := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets/%s", m.host, pathSegment(namespace), pathSegment(name))
	status, body, ok := m.getBounded(ctx, secretURL)
	if !ok {
		return false
	}
	switch {
	case status == http.StatusNotFound && isK8sNotFoundStatus(bytes.NewReader(body)):
		return true
	case status != http.StatusUnauthorized && status != http.StatusForbidden:
		return false // the Secret is still there, or the answer is not the API's
	}
	status, body, ok = m.getBounded(ctx, m.host+"/version")
	return ok && status == http.StatusOK && isK8sVersionInfo(body)
}

// getBounded performs a GET with the minter's credentials and returns the status and
// at most maxK8sStatusBytes of body. ok is false on a transport or read error or an
// oversized body.
func (m *realK8sMinter) getBounded(ctx context.Context, url string) (status int, body []byte, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) // #nosec G107 -- host is operator-configured/in-cluster
	if err != nil {
		return 0, nil, false
	}
	req.Header.Set("Authorization", bearerPrefix+m.token)
	req.Header.Set("Accept", mimeJSON)
	resp, err := m.hc.Do(req)
	if err != nil {
		return 0, nil, false
	}
	defer drainAndClose(resp)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxK8sStatusBytes+1))
	if err != nil || len(raw) > maxK8sStatusBytes {
		return 0, nil, false
	}
	return resp.StatusCode, raw, true
}

// isK8sVersionInfo reports whether body is exactly one JSON object shaped like the
// API server's /version answer: non-empty major and minor strings and a gitVersion
// starting with "v".
func isK8sVersionInfo(body []byte) bool {
	var v struct {
		Major      string `json:"major"`
		Minor      string `json:"minor"`
		GitVersion string `json:"gitVersion"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&v) != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return v.Major != "" && v.Minor != "" && strings.HasPrefix(v.GitVersion, "v")
}

// maxK8sStatusBytes bounds the body read to recognise a NotFound Status object
// (a real one is well under 1 KiB); a larger 404 body is never accepted as one.
const maxK8sStatusBytes = 64 << 10

// isK8sNotFoundStatus reports whether body is exactly one JSON object that is a
// Kubernetes Status with reason NotFound: the API server's explicit "this object
// does not exist" signal. The read is bounded, the decoder is strict (one value, no
// trailing data) and the body is never echoed. It cannot prove the answer came from
// a real API server (a body can be forged by whoever sits on the path), only that
// the answer is the API's own typed one and not a bare status code.
func isK8sNotFoundStatus(body io.Reader) bool {
	raw, err := io.ReadAll(io.LimitReader(body, maxK8sStatusBytes+1))
	if err != nil || len(raw) > maxK8sStatusBytes {
		return false
	}
	var st struct {
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&st) != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF { // trailing data after the one value
		return false
	}
	return st.Kind == "Status" && st.Reason == "NotFound"
}

// pathSegment guards a namespace/service-account name placed into the request path: K8s
// names are DNS labels (lowercase alphanumerics and '-'), so anything else is rejected
// rather than escaped, closing off path traversal in the constructed URL. The '.'
// character is rejected explicitly to block dot-segment sequences (`.`, `..`) even
// when combined with url.PathEscape, then url.PathEscape is applied to the accepted
// value to neutralise any unexpected metacharacters that survive the allowlist.
func pathSegment(s string) string {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/?#%.") {
		return "INVALID"
	}
	return url.PathEscape(s)
}

func init() {
	registerCloudEngine("kubernetes", func() (CredentialEngine, error) { return &KubernetesEngine{}, nil })
}
