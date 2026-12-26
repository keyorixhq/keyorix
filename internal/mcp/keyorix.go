// Package mcp implements a Model Context Protocol (MCP) server that exposes Keyorix secret
// access to an AI agent over stdio (ADR-061): static secrets read-only, dynamic secrets as
// short-lived leases the identity can issue and revoke itself. It is a thin, audited proxy
// in front of the Keyorix API: every call carries a least-privilege machine-identity
// token and is subject to Keyorix's scoped permission, max_reads, suspension, and audit.
// Secret values and lease credentials are never logged; a lease credential is returned
// only by keyorix_issue_lease (ADR-061 Amendment 1 §4).
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/netutil"
)

// KeyorixClient reads secrets from a Keyorix server with a bearer (machine-identity)
// token. It satisfies SecretReader.
type KeyorixClient struct {
	baseURL string
	token   string
	hc      *http.Client
	// userAgent is sent on every request, so the server's audit log (secret access
	// log, user_agent) tells an MCP read from other clients.
	userAgent string
}

// SetVersion sets the version in the client's User-Agent and X-Keyorix-Client header
// ("keyorix-mcp/<version>").
// Without it the client identifies as "keyorix-mcp/dev".
func (c *KeyorixClient) SetVersion(version string) {
	c.userAgent = "keyorix-mcp/" + version
}

// NewKeyorixClient builds a client for the given Keyorix base URL and bearer token.
// Rejects a non-https baseURL unless the host is loopback (#122): every read carries
// the bearer token in its Authorization header AND returns a plaintext secret value in
// its response body, so an http:// endpoint (misconfiguration, or a MITM downgrading a
// redirect) ships both in cleartext over the network. Mirrors the same
// https-except-loopback rule already enforced for KEYORIX_URL-style bearer-token
// clients elsewhere (internal/k8ssync/config.go, internal/storage/remote/config.go).
func NewKeyorixClient(baseURL, token string) (*KeyorixClient, error) {
	if err := validateKeyorixClientURL(baseURL); err != nil {
		return nil, err
	}
	c := &KeyorixClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		hc:      &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseRedirect},

		userAgent: "keyorix-mcp/dev",
	}
	// Re-validate via a direct read of c.baseURL (not just the constructor's baseURL
	// parameter above): a CodeQL static-analysis limitation can't connect a validator
	// call on a parameter to a later read of the field it was stored into, so without
	// this second, field-level call every c.baseURL read downstream (getJSON below)
	// is indistinguishable from an unvalidated destination to that analysis.
	if err := validateKeyorixClientURL(c.baseURL); err != nil {
		return nil, err
	}
	return c, nil
}

// refuseRedirect blocks the http.Client from following ANY redirect. Go's default
// redirect behavior only strips the Authorization header when the redirect target's
// Host differs from the original — it never checks scheme. A same-host redirect from
// https:// to http:// (a misconfigured reverse proxy in front of the Keyorix server, or
// a compromised server) would otherwise keep this client's bearer token attached and
// send it — and the plaintext secret value in the response — over cleartext.
// validateKeyorixClientURL above already refuses a non-loopback http:// baseURL up front, but
// that only checks the INITIAL request's scheme; Go's redirect-following would still
// happily downgrade mid-request without this. This client only ever talks to a single,
// fixed, caller-supplied KEYORIX_URL and has no legitimate reason to follow a redirect
// at all, so refusing every redirect outright is the simplest and safest fix.
func refuseRedirect(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("keyorix: refusing to follow redirect to %q", netutil.RedactURLHost(req.URL.String()))
}

// validateKeyorixClientURL rejects a Keyorix base URL that is not https (http is allowed only
// for a loopback host — local development/testing against a Keyorix instance running
// on the same machine as the MCP server).
func validateKeyorixClientURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid KEYORIX_URL %q", netutil.RedactURLHost(raw))
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("KEYORIX_URL %q must use https (http is allowed only for localhost): the bearer token and every secret value read through it would otherwise travel in plaintext", netutil.RedactURLHost(raw))
	default:
		return fmt.Errorf("KEYORIX_URL %q must use https", netutil.RedactURLHost(raw))
	}
}

// SecretInfo is a discovery entry: a usable reference plus minimal metadata (no value).
type SecretInfo struct {
	Ref  string `json:"ref"`
	Type string `json:"type,omitempty"`
}

// GetSecret returns the value of the secret referenced by "project/environment/name"
// via the by-reference read endpoint (ADR-059).
func (c *KeyorixClient) GetSecret(ctx context.Context, ref string) (string, error) {
	q := url.Values{}
	q.Set("ref", ref)
	var body struct {
		Value string `json:"value"`
	}
	if err := c.doJSON(ctx, "/api/v1/secrets/value?"+q.Encode(), &body, true); err != nil {
		return "", err
	}
	return body.Value, nil
}

// ErrProjectRequired is returned by ListSecrets when the project to list cannot be
// chosen: the machine-identity token sees none or several projects and the caller named
// none. The server refuses a machine-token listing without a project_id, so the project
// must come from the caller. The text names the missing argument and is safe to show
// the calling agent; it reveals no project name.
var ErrProjectRequired = errors.New(`the "project" argument is required: this token is not scoped to exactly one project, so say which project to list`)

// ListSecrets returns the references the token can see in one project, optionally
// filtered to one environment. Metadata only — no values are read. Capped at one page
// (100). The second return value is true when the server returned a full page (≥100
// entries), indicating that results may be incomplete (MCP-005).
//
// A machine token must name a project_id (the server answers 400 otherwise), so the
// project name is resolved to its id through GET /api/v1/projects, which returns only
// the projects the token can read. With no project given, the token's single visible
// project is used; zero or several yields ErrProjectRequired.
func (c *KeyorixClient) ListSecrets(ctx context.Context, project, environment string) ([]SecretInfo, bool, error) {
	projectID, err := c.resolveProjectID(ctx, project)
	if err != nil {
		return nil, false, err
	}
	var body struct {
		Secrets []struct {
			Name            string `json:"Name"`
			Type            string `json:"Type"`
			ProjectName     string `json:"project_name"`
			EnvironmentName string `json:"environment_name"`
		} `json:"secrets"`
	}
	q := url.Values{}
	q.Set("page_size", "100")
	q.Set("project_id", strconv.FormatUint(uint64(projectID), 10))
	if err := c.getJSON(ctx, "/api/v1/secrets?"+q.Encode(), &body); err != nil {
		return nil, false, err
	}
	truncated := len(body.Secrets) >= 100
	out := make([]SecretInfo, 0, len(body.Secrets))
	for _, s := range body.Secrets {
		if environment != "" && !strings.EqualFold(s.EnvironmentName, environment) {
			continue
		}
		if s.ProjectName == "" || s.EnvironmentName == "" || s.Name == "" {
			continue // can't form an unambiguous ref without all three parts
		}
		out = append(out, SecretInfo{
			Ref:  s.ProjectName + "/" + s.EnvironmentName + "/" + s.Name,
			Type: s.Type,
		})
	}
	return out, truncated, nil
}

// resolveProjectID maps a project name (matched case-insensitively, like the environment
// filter) to its id among the projects the token can read, or picks the only visible
// project when name is empty.
func (c *KeyorixClient) resolveProjectID(ctx context.Context, name string) (uint, error) {
	var body struct {
		Projects []struct {
			ID   uint   `json:"id"`
			Name string `json:"name"`
		} `json:"projects"`
	}
	if err := c.getJSON(ctx, "/api/v1/projects", &body); err != nil {
		return 0, err
	}
	if name == "" {
		if len(body.Projects) != 1 {
			return 0, ErrProjectRequired
		}
		return body.Projects[0].ID, nil
	}
	for _, p := range body.Projects {
		if strings.EqualFold(p.Name, name) {
			return p.ID, nil
		}
	}
	return 0, errProjectNotVisible
}

// errProjectNotVisible is the same answer for a project that does not exist and one the
// token cannot read, so the list tool is not an existence oracle (#122).
var errProjectNotVisible = errors.New("project not found or not visible to this token")

// classifyRefusal returns the stable-code refusal a 403/409 value-read response carries
// (server/http/handlers/openapi.yaml, SecretReadRefused; ERRMAP-1; ADR-061 A1 §3), or
// nil for any other body. The token is fine in these cases, so "not authorized" would
// send the assistant after the wrong fix. Only the code and the structured details are
// read; the server's message text is never used.
func classifyRefusal(resp *http.Response) *ReadRefusal {
	var env struct {
		Error   string          `json:"error"`
		Details json.RawMessage `json:"details"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&env) != nil || !isKnownRefusal(env.Error) {
		return nil
	}
	r := &ReadRefusal{Code: env.Error, Status: resp.StatusCode}
	if env.Error == codeNotReleasedToAgent {
		// A details block that does not parse leaves the zero value: the text then
		// falls back to the role name and no metadata line.
		_ = json.Unmarshal(env.Details, &r.Details)
	}
	return r
}

// getJSON performs an authenticated GET and decodes the {"data": …} envelope into out.
func (c *KeyorixClient) getJSON(ctx context.Context, path string, out any) error {
	return c.doJSON(ctx, path, out, false)
}

// doJSON is getJSON; requirePolicy makes a success response without the
// X-Keyorix-Agent-Policy marker an ErrServerTooOld, before the body is decoded (a value
// read: a server older than ADR-061 A1 would release every value to an agent).
func (c *KeyorixClient) doJSON(ctx context.Context, path string, out any, requirePolicy bool) error {
	return c.roundTrip(ctx, http.MethodGet, path, nil, out, requestOpts{requirePolicy: requirePolicy})
}

// requestOpts selects how roundTrip reads the answer.
type requestOpts struct {
	// requirePolicy: see doJSON.
	requirePolicy bool
	// leaseRoute marks the lease and access routes (ADR-061 A1 §4): an unmatched route is
	// an old server (ErrServerTooOld), and any other failure is a *statusError that carries
	// the status only, never the body, so the tool maps it to a fixed text.
	leaseRoute bool
}

// roundTrip performs an authenticated request (body, when set, is a JSON document) and
// decodes the {"data": …} envelope into out.
func (c *KeyorixClient) roundTrip(ctx context.Context, method, path string, body []byte, out any, o requestOpts) error {
	// c.hc (built in NewKeyorixClient above) already sets CheckRedirect to
	// refuseRedirect, and c.baseURL is scheme-validated by validateKeyorixClientURL in
	// NewKeyorixClient (both the constructor parameter AND a direct c.baseURL
	// field read, so this destination is validated by the query's own model too).
	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// ADR-061 A1 §3: the same "keyorix-mcp/<version>" as the User-Agent, in a header the
	// server reads. A client claim: it only ever adds a refusal for a non-agent token.
	req.Header.Set(clientHeader, c.userAgent)

	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", withCAHint(err))
	}
	defer resp.Body.Close() //nolint:errcheck

	requirePolicy := o.requirePolicy
	if o.leaseRoute && resp.StatusCode >= 400 {
		return leaseRouteError(resp)
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusConflict {
		if refusal := classifyRefusal(resp); refusal != nil {
			return refusal
		}
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("not authorized (HTTP %d) — check the token and its secrets.read permission", resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("not found")
	case resp.StatusCode == http.StatusBadRequest:
		return fmt.Errorf("invalid request (want a project/environment/name reference)")
	case resp.StatusCode >= 400:
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	if requirePolicy && resp.Header.Get(agentPolicyHeader) != "1" {
		return ErrServerTooOld
	}

	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&env); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if env.Data == nil {
		return fmt.Errorf("empty data in response")
	}
	return json.Unmarshal(env.Data, out)
}
