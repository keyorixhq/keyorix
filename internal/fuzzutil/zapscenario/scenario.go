// Package zapscenario turns auth-event sequences (the symbols of the auth
// state-machine learner, docs/fuzzing/auth-fsm-learn.md, and the rows of
// docs/fuzzing/adr-temporal-claims.tsv) into HTTP scenarios a DAST tool or a
// plain replayer can run, and replays them.
//
// A scenario never contains a credential: principals are placeholders
// (${TOKEN:ops}, ${PASSWORD:user-a}, ${TOTP:user-a}) that the runner's Env
// fills in. See docs/fuzzing/learner-to-zap.md.
//
// What this does NOT verify: the audit log (neither source observes it), the
// time-dependent behaviour (clock jumps are not expressible over HTTP), or
// anything about the server beyond the status class and who-am-I label of
// the steps that carry an expectation.
package zapscenario

// SchemaVersion is the value of Scenario.Schema.
const SchemaVersion = "learner-zap/1"

// Conventions are the cookie and header names the server uses; the exporter
// is given them (from server/middleware) so they are never retyped here.
type Conventions struct {
	SessionCookie      string `json:"session_cookie"`
	AdminSessionCookie string `json:"admin_session_cookie"`
	CSRFCookie         string `json:"csrf_cookie"`
	CSRFHeader         string `json:"csrf_header"`
}

// Principal is a placeholder identity the runner resolves.
type Principal struct {
	Name         string   `json:"name"`
	Role         string   `json:"role"`
	Placeholders []string `json:"placeholders"`
}

// Expect is the assertion on one step. Empty fields are not asserted.
type Expect struct {
	Outcome     string `json:"outcome,omitempty"`      // allow (2xx) | deny (4xx or 429)
	StatusClass string `json:"status_class,omitempty"` // exact class: 2xx, 4xx, 429
	Status      int    `json:"status,omitempty"`       // exact code
	As          string `json:"as,omitempty"`           // who-am-I label of THIS response
	Probe       string `json:"probe,omitempty"`        // who-am-I label of the main jar after the step (extra GET /api/v1/auth/profile)
}

// Step is one HTTP request.
type Step struct {
	N              int               `json:"n"`
	Symbol         string            `json:"symbol"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	Body           string            `json:"body,omitempty"`   // raw JSON text, may hold placeholders
	Bearer         string            `json:"bearer,omitempty"` // Authorization: Bearer <template>
	Jar            string            `json:"jar,omitempty"`    // cookie jar: main | other | "" (none)
	Cookies        map[string]string `json:"cookies,omitempty"`
	Capture        map[string]string `json:"capture,omitempty"` // variable -> json:<dotted path> | cookie:<name>
	RotatePassword string            `json:"rotate_password,omitempty"`
	Expect         Expect            `json:"expect"`
}

// Scenario is one exported sequence.
type Scenario struct {
	Schema        string      `json:"schema"`
	ID            string      `json:"id"`
	Source        string      `json:"source"` // claim | model
	Origin        string      `json:"origin"` // claim id or model state name
	Description   string      `json:"description"`
	ClaimStatus   string      `json:"claim_status,omitempty"` // claims only: enforced | known-open | adr-stale | test-wrong
	Sequence      []string    `json:"sequence"`
	Preconditions []string    `json:"preconditions,omitempty"`
	Audit         string      `json:"audit"`
	Conventions   Conventions `json:"conventions"`
	Principals    []Principal `json:"principals"`
	Steps         []Step      `json:"steps"`
}

// AuditNote is the fixed text of Scenario.Audit.
const AuditNote = "not asserted: neither the learner nor the claim table observes audit rows"
