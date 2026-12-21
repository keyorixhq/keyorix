package mcp

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Wire contract with the server (ADR-061 Amendment 1 §3; internal/core
// agent_value_release.go): the client claim keyorix-mcp sends on every request, the
// marker a policy-enforcing server puts on a value response, and the two refusal codes
// of an agent value read.
const (
	clientHeader      = "X-Keyorix-Client"
	agentPolicyHeader = "X-Keyorix-Agent-Policy"

	codeNotReleasedToAgent = "SecretValueNotReleasedToAgent"
	codeMcpRequiresAgent   = "McpRequiresAgentIdentity"

	// defaultReleaseRole is the built-in role that releases static values to an agent
	// (ADR-061 A1 §2). Used only when the server's refusal does not name one.
	defaultReleaseRole = "project_agent_static_values"
)

// Fixed tool-result texts (ADR-061 A1 §3). They are local, never the server's own text.
const (
	mcpRequiresAgentText = "this token is not an agent identity; create one with " +
		"`keyorix machine create --name <name> --type agent --project <p>` and use its token"
	serverTooOldText = "the Keyorix server is older than this keyorix-mcp; upgrade the server"
)

// ErrServerTooOld is returned by GetSecret for a value response that lacks the
// X-Keyorix-Agent-Policy marker: a server older than ADR-061 A1 would release every
// value to an agent, so the value is dropped and never reaches the model (fail closed).
var ErrServerTooOld = errors.New(serverTooOldText)

// stateRefusalText describes the four secret-state refusals of a value read
// (server/http/handlers/openapi.yaml, SecretReadRefused; ERRMAP-1). The token is fine in
// these cases, so "not authorized" would send the assistant after the wrong fix.
var stateRefusalText = map[string]string{
	"SecretAccessOutsideSchedule": "the secret is outside its access schedule (SecretAccessOutsideSchedule)",
	"SecretExpired":               "the secret has expired (SecretExpired)",
	"SecretSuspended":             "the secret is suspended (SecretSuspended)",
	"SecretMaxReadsExhausted":     "the secret has reached its maximum number of reads (SecretMaxReadsExhausted)",
}

// ReadRefusal is a value read the server refused with a stable code that says why. It is
// the only server answer the model gets to see a reason for; a plain 403 or 404 stays
// the generic error (MCP-4), so an agent value refusal is never shown as "not found" or
// as a generic 403.
type ReadRefusal struct {
	Code    string
	Status  int
	Details agentRefusalDetails
}

// agentRefusalDetails is the `details` of SecretValueNotReleasedToAgent: metadata that
// secrets.read already lets the caller list, never a value.
type agentRefusalDetails struct {
	Identity     string `json:"identity"`
	Project      string `json:"project"`
	Environment  string `json:"environment"`
	RequiredRole string `json:"required_role"`
	Secret       struct {
		Name      string  `json:"name"`
		Type      string  `json:"type"`
		Version   int     `json:"version"`
		UpdatedAt string  `json:"updated_at"`
		ExpiresAt *string `json:"expires_at"`
	} `json:"secret"`
}

// Error is for the operator's stderr: the code and status, no server text.
func (r *ReadRefusal) Error() string {
	if desc, ok := stateRefusalText[r.Code]; ok {
		return fmt.Sprintf("%s (HTTP %d)", desc, r.Status)
	}
	return fmt.Sprintf("%s (HTTP %d)", r.Code, r.Status)
}

// isKnownRefusal reports whether code is one keyorix-mcp maps to a fixed text.
func isKnownRefusal(code string) bool {
	if _, ok := stateRefusalText[code]; ok {
		return true
	}
	return code == codeNotReleasedToAgent || code == codeMcpRequiresAgent
}

// Text is the tool-result text for ref. Fixed per code; the values filled in from the
// server's details are sanitized, because they come over the wire into the model's context.
func (r *ReadRefusal) Text(ref string) string {
	switch r.Code {
	case codeMcpRequiresAgent:
		return mcpRequiresAgentText
	case codeNotReleasedToAgent:
		return r.notReleasedText(ref)
	}
	if desc, ok := stateRefusalText[r.Code]; ok {
		return fmt.Sprintf("The secret %q cannot be read: %s", ref, desc)
	}
	return genericReadError
}

// safeToken matches a value that is safe to place in a shell command shown to the model.
var safeToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (r *ReadRefusal) notReleasedText(ref string) string {
	d := r.Details
	var b strings.Builder
	fmt.Fprintf(&b, "The value of %q is not released to agents.\n", ref)
	if line := secretMetaLine(d); line != "" {
		b.WriteString(line + "\n")
	}
	role := d.RequiredRole
	if role == "" {
		role = defaultReleaseRole
	}
	if safeToken.MatchString(d.Identity) && safeToken.MatchString(d.Project) && safeToken.MatchString(role) {
		fmt.Fprintf(&b, "To release it, a project admin of %q runs:\n  keyorix machine grant-role %s --project %s --role %s",
			d.Project, d.Identity, d.Project, role)
	} else {
		fmt.Fprintf(&b, "To release it, a project admin must grant this identity the role %s.", defaultReleaseRole)
	}
	return b.String()
}

// secretMetaLine renders "Secret: type api_key, version 4, updated 2026-12-01, no
// expiry." from whatever parts the server sent and are well-formed.
func secretMetaLine(d agentRefusalDetails) string {
	if d.Secret.Name == "" {
		// No secret block arrived (the server always names the secret in it): "no
		// expiry" would be a claim with nothing behind it.
		return ""
	}
	var parts []string
	if t := cleanText(d.Secret.Type, 64); t != "" {
		parts = append(parts, "type "+t)
	}
	if d.Secret.Version > 0 {
		parts = append(parts, "version "+strconv.Itoa(d.Secret.Version))
	}
	if day, ok := dateOnly(d.Secret.UpdatedAt); ok {
		parts = append(parts, "updated "+day)
	}
	if d.Secret.ExpiresAt == nil {
		parts = append(parts, "no expiry")
	} else if day, ok := dateOnly(*d.Secret.ExpiresAt); ok {
		parts = append(parts, "expires "+day)
	}
	if len(parts) == 0 {
		return ""
	}
	return "Secret: " + strings.Join(parts, ", ") + "."
}

func dateOnly(rfc3339 string) (string, bool) {
	t, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return "", false
	}
	return t.UTC().Format("2006-01-02"), true
}

// cleanText keeps only letters, digits, punctuation and plain spaces (no control or
// format characters, no newlines), capped to max runes. A value that does not survive
// whole is dropped rather than shown cut or altered.
func cleanText(s string, max int) string {
	s = strings.TrimSpace(s)
	if s == "" || len([]rune(s)) > max {
		return ""
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsPunct(r) || r == ' ' || r == '_' || r == '-') {
			return ""
		}
	}
	return s
}
