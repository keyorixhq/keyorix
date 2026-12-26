package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Client side of the agent lease routes (ADR-061 Amendment 1 §4; server
// server/http/handlers/agent_lease.go). The answers carry a lease credential, so nothing
// in this file logs, formats or wraps a response body: a failure is a status code only.

// LeaseAPI is the slice of Keyorix the three lease tools need. Satisfied by *KeyorixClient;
// a SecretReader that does not implement it answers the lease tools with a generic error.
type LeaseAPI interface {
	IssueLease(ctx context.Context, ref string, ttlSeconds int) (*IssuedLease, error)
	RevokeLease(ctx context.Context, leaseID string) error
	AgentAccess(ctx context.Context) (*AccessView, error)
}

// IssuedLease is the one-time credential of POST /api/v1/dynamic-secrets/issue.
type IssuedLease struct {
	LeaseID   string            `json:"lease_id"`
	Username  string            `json:"username,omitempty"`
	Password  string            `json:"password,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	ExpiresAt time.Time         `json:"expires_at"`
}

// String and GoString keep the credential out of any %v or %#v the code (or a later
// change) formats.
func (l IssuedLease) String() string   { return "IssuedLease{credential redacted}" }
func (l IssuedLease) GoString() string { return l.String() }

// AccessView is GET /api/v1/agent/access: refs and lease types, never a value.
type AccessView struct {
	Secrets []struct {
		Ref      string `json:"ref"`
		Type     string `json:"type"`
		Released bool   `json:"released"`
	} `json:"secrets"`
	DynamicConfigs []struct {
		Ref         string `json:"ref"`
		BackendType string `json:"backend_type"`
		Disabled    bool   `json:"disabled"`
	} `json:"dynamic_configs"`
	LeaseDefaultTTLSeconds int  `json:"lease_default_ttl_seconds"`
	LeaseMaxTTLSeconds     int  `json:"lease_max_ttl_seconds"`
	Truncated              bool `json:"truncated"`
}

// statusError is a lease-route failure: the HTTP status and nothing from the body.
type statusError struct{ Status int }

func (e *statusError) Error() string { return fmt.Sprintf("HTTP %d", e.Status) }

// leaseRouteError classifies a 4xx/5xx answer of a lease route. A server that predates the
// route answers with the router's own 404 (error "NotFound") or 405; the handlers' 404 for
// an unknown config carries another error name, so the two are told apart by that name.
func leaseRouteError(resp *http.Response) error {
	if resp.StatusCode == http.StatusMethodNotAllowed {
		return ErrServerTooOld
	}
	if resp.StatusCode == http.StatusNotFound {
		var env struct {
			Error string `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&env) == nil && env.Error == "NotFound" {
			return ErrServerTooOld
		}
	}
	return &statusError{Status: resp.StatusCode}
}

// IssueLease issues a lease from the dynamic-secret config that ref
// ("project/environment/config-name") names. ttlSeconds <= 0 leaves the TTL to the server
// (900 s for an agent identity); the server lowers a request above its ceiling, so the
// answer's ExpiresAt, not ttlSeconds, says what was granted.
func (c *KeyorixClient) IssueLease(ctx context.Context, ref string, ttlSeconds int) (*IssuedLease, error) {
	var body []byte
	if ttlSeconds > 0 {
		body, _ = json.Marshal(map[string]int{"ttl_seconds": ttlSeconds})
	}
	q := url.Values{}
	q.Set("ref", ref)
	var lease IssuedLease
	if err := c.roundTrip(ctx, http.MethodPost, "/api/v1/dynamic-secrets/issue?"+q.Encode(), body, &lease, requestOpts{leaseRoute: true}); err != nil {
		return nil, err
	}
	return &lease, nil
}

// RevokeLease revokes a lease this identity issued (the server answers 403 for any other).
func (c *KeyorixClient) RevokeLease(ctx context.Context, leaseID string) error {
	var out struct {
		Status string `json:"status"`
	}
	path := "/api/v1/dynamic-secrets/leases/" + url.PathEscape(leaseID) + "/revoke-own"
	return c.roundTrip(ctx, http.MethodPost, path, nil, &out, requestOpts{leaseRoute: true})
}

// AgentAccess returns what the calling agent identity may read and lease.
func (c *KeyorixClient) AgentAccess(ctx context.Context) (*AccessView, error) {
	var view AccessView
	if err := c.roundTrip(ctx, http.MethodGet, "/api/v1/agent/access", nil, &view, requestOpts{leaseRoute: true}); err != nil {
		return nil, err
	}
	return &view, nil
}
