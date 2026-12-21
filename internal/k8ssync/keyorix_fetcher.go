package k8ssync

import (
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
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/keyorixhq/keyorix/internal/netutil"
)

// ErrUpstreamGone is a sentinel a Fetch error wraps only when the server said explicitly
// that the secret does not exist (for this agent): a 404 on the by-name lookup or the
// value read whose body carries details.reason "secret_not_found"
// (INV-KSYNC-gone-only-on-server-reason). Nothing else wraps it: not a 403 (no server
// path proves a revocation, see forbiddenError), not the environment list in any form
// (environmentListError), not a transient failure (network error, timeout, 5xx). #140:
// the sync loop uses it to remove a deleted secret's stale materialized value from the
// cluster; every other failure leaves the target Secret as it is.
var ErrUpstreamGone = errors.New("k8ssync: secret not found upstream")

// ErrUnauthorized is what a Fetch error wraps on HTTP 401, classified from the response
// status alone: the agent's OWN bearer token was rejected (invalid, expired or rotated).
// That says nothing about the referenced secret or the agent's grant on it, so it is NOT
// ErrUpstreamGone: the engine never wipes on it, whatever prune_on_revoke says (Andrei,
// 2026-10-13). The target Secret is kept, the failure is counted as auth_failed and
// reported, and the pass backs off like any failure until the token is fixed.
var ErrUnauthorized = errors.New("k8ssync: Keyorix rejected the agent's credential (HTTP 401)")

// ErrUnreachable, ErrTimeout and ErrServerError are what a Fetch error wraps when Keyorix
// could not answer: no response arrived (connection refused, DNS, TLS), the request timed
// out, or the server answered 5xx. They are classified from the transport error and the
// status alone and mirror the operator's keyorix.ErrUnreachable / ErrTimeout /
// ErrServerError. The target Secret is kept, the target is counted failed AND
// keyorix_unreachable, and the pass log says KeyorixUnreachable with the reason.
var (
	ErrUnreachable = errors.New("k8ssync: Keyorix server unreachable")
	ErrTimeout     = errors.New("k8ssync: Keyorix request timed out")
	ErrServerError = errors.New("k8ssync: Keyorix server error (5xx)")
)

// fetchUnavailableReason returns "unreachable", "timeout" or "server_error" (the same
// reason values as the operator's keyorix_operator_fetch_errors_total label) for an error
// wrapping one of the could-not-answer sentinels, "" otherwise.
func fetchUnavailableReason(err error) string {
	switch {
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrServerError):
		return "server_error"
	case errors.Is(err, ErrUnreachable):
		return "unreachable"
	}
	return ""
}

// errRedirectRefused is what refuseRedirect returns. It carries no part of the redirect
// target: the Location header is server-controlled (#4062, KFZ-2026-181).
var errRedirectRefused = errors.New("k8ssync: refusing to follow redirect")

// transportError is a transport failure with a FIXED message. The http.Client error is
// deliberately not printed: its *url.Error layer repeats the request or redirect URL, and
// net/http builds malformed-status and malformed-head texts from the bytes the server
// sent, all of which are server-controlled (#4062, KFZ-2026-181). The cause stays on the
// Unwrap chain so errors.Is(err, context.DeadlineExceeded) and friends keep working.
type transportError struct {
	msg    string
	kind   error // ErrTimeout, ErrUnreachable, or nil for an abandoned pass
	causes []error
}

func (e *transportError) Error() string { return e.msg }

func (e *transportError) Unwrap() []error {
	out := make([]error, 0, 1+len(e.causes))
	if e.kind != nil {
		out = append(out, e.kind)
	}
	return append(out, e.causes...)
}

// classifyTransportError wraps a failed http.Client.Do error with ErrTimeout or
// ErrUnreachable under a fixed message. A cancelled context (the pass was abandoned) is
// left unclassified.
func classifyTransportError(err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return &transportError{msg: "request failed: " + context.Canceled.Error(), causes: []error{err}}
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return &transportError{msg: "request failed: " + ErrTimeout.Error(), kind: ErrTimeout, causes: []error{err}}
	case errors.Is(err, errRedirectRefused):
		return &transportError{msg: "request failed: " + errRedirectRefused.Error() + ": " + ErrUnreachable.Error(), kind: ErrUnreachable, causes: []error{err}}
	default:
		return &transportError{msg: "request failed: " + ErrUnreachable.Error(), kind: ErrUnreachable, causes: []error{err}}
	}
}

// ErrSourceSuspended and ErrSourceExpired are what a Fetch error wraps when the server
// answers 409 SecretSuspended / SecretExpired. Neither says the secret is gone or access
// was cut (resuming or extending restores the read), so neither is ErrUpstreamGone and
// neither removes anything: the engine retains the target Secret (or, for a suspended
// source with on_suspend: clear, empties its keys) and reports the state.
var (
	ErrSourceSuspended = errors.New("k8ssync: source secret is suspended")
	ErrSourceExpired   = errors.New("k8ssync: source secret has expired")
)

// ErrSourceClearRequested is wrapped together with ErrSourceSuspended when the 409
// SecretSuspended envelope carries details.clear_synced_copies=true: whoever suspended the
// secret asked, for this suspension, that the synced copies be cleared (a compromise
// response). The engine then treats that mapping as on_suspend: clear whatever the config
// says, with exactly the clear semantics (empty only that key in a Secret the agent owns).
// It is never set on any other refusal.
var ErrSourceClearRequested = errors.New("k8ssync: the suspension requests clearing the synced copies")

// secretStateRefusal classifies a 403/409 whose envelope names a secret-state
// refusal of a value read (server/http/handlers/openapi.yaml, SecretReadRefused;
// ERRMAP-1), or returns nil for any other body. Suspended and expired wrap their own
// sentinels (never ErrUpstreamGone); a read outside the secret's access schedule, or
// with its max-reads budget spent, is a plain transient error. In every case the synced
// value stays. It reads at most maxResponseBodyBytes of the body.
func secretStateRefusal(resp *http.Response) error {
	var env struct {
		Error   string          `json:"error"`
		Details json.RawMessage `json:"details"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&env) != nil {
		return nil
	}
	// code is the server-supplied error string, made safe to print: control
	// characters stripped, length bounded. Every use below formats it with %q.
	code := sanitizeServerString(env.Error)
	switch env.Error {
	case "SecretSuspended":
		// details is decoded on its own: a shape this agent does not know drops only the
		// request marker (the config's own on_suspend then decides), never the code.
		var details struct {
			ClearSyncedCopies bool `json:"clear_synced_copies"`
		}
		if len(env.Details) > 0 {
			_ = json.Unmarshal(env.Details, &details)
		}
		if details.ClearSyncedCopies {
			return fmt.Errorf("%q (HTTP %d, clear_synced_copies): %w: %w", code, resp.StatusCode, ErrSourceSuspended, ErrSourceClearRequested)
		}
		return fmt.Errorf("%q (HTTP %d): %w", code, resp.StatusCode, ErrSourceSuspended)
	case "SecretExpired":
		// An expired secret that is also suspended with the clear marker answers
		// SecretExpired carrying details.clear_synced_copies (#3215): clear, not retain.
		// Wrapped as suspended+clear (the engine tests suspended first); ErrSourceExpired
		// stays in the chain. An expired secret without the marker is unchanged.
		var details struct {
			ClearSyncedCopies bool `json:"clear_synced_copies"`
		}
		if len(env.Details) > 0 {
			_ = json.Unmarshal(env.Details, &details)
		}
		if details.ClearSyncedCopies {
			return fmt.Errorf("%q (HTTP %d, clear_synced_copies): %w: %w: %w", code, resp.StatusCode, ErrSourceSuspended, ErrSourceClearRequested, ErrSourceExpired)
		}
		return fmt.Errorf("%q (HTTP %d): %w", code, resp.StatusCode, ErrSourceExpired)
	case "SecretAccessOutsideSchedule", "SecretMaxReadsExhausted":
		return fmt.Errorf("value read refused: %q (HTTP %d)", code, resp.StatusCode)
	}
	return nil
}

// secretNotFoundReason is the stable machine-readable marker the server puts in
// details.reason of the 404 that means "this secret does not exist (for you)"
// (server/http/handlers, SecretNotFound response). It is the ONLY thing that makes a 404
// ErrUpstreamGone (INV-KSYNC-gone-only-on-server-reason): the status alone, the error
// label and the message text are not, because the router's generic 404, a reverse proxy
// or a wrong base URL path answer a 404 as well, and pruning on those would delete a
// live secret's synced copy.
const secretNotFoundReason = "secret_not_found"

// serverReason returns details.reason of an error body, read through the same bounded
// reader as secretStateRefusal, or "" when the body is not a JSON object whose details
// is an object with a string reason. It is the only place a gone decision reads the
// server's reason from (INV-KSYNC-gone-only-on-server-reason). The body is never printed.
func serverReason(resp *http.Response) string {
	var env struct {
		Details json.RawMessage `json:"details"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&env) != nil || len(env.Details) == 0 {
		return ""
	}
	var details struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(env.Details, &details) != nil {
		return ""
	}
	return details.Reason
}

// goneReasons maps an HTTP status to the server reasons that make it ErrUpstreamGone on
// a secret route. A 403 has none: on the routes the agent calls the server answers 403
// for a grant that is missing now (never granted, removed, or scoped to another
// environment), for a secret that does not exist when the caller does not hold the read
// permission globally (anti-enumeration), for a storage read fault seen by such a
// caller, for a token used outside its allowed networks and for a server without its
// core service, and a proxy or ingress answers 403 too. None of them proves a
// revocation, so no 403 prunes (docs/adr-133-k8s-sync-resolve-secret-by-name.md,
// 2026-12-21 amendment). A reason a 403 carries anyway is ignored.
var goneReasons = map[int]string{
	http.StatusNotFound: secretNotFoundReason,
}

// isGone reports whether resp, an answer on a secret route, carries the one server
// reason that makes its status ErrUpstreamGone.
func isGone(resp *http.Response) bool {
	want, ok := goneReasons[resp.StatusCode]
	return ok && serverReason(resp) == want
}

// notFoundError classifies a 404 on a secret route. It is ErrUpstreamGone only when the
// body carries secretNotFoundReason (isGone); every other 404 is a plain error that is
// not gone and says so.
func notFoundError(resp *http.Response) error {
	if isGone(resp) {
		return fmt.Errorf("not found (HTTP 404, reason %s): %w", secretNotFoundReason, ErrUpstreamGone)
	}
	return errors.New("the server did not recognise the request (HTTP 404 without the " + secretNotFoundReason +
		" reason): nothing was removed; the agent and the server must come from the same release")
}

// maxServerErrorStringBytes bounds how much of a server-supplied error string is
// carried into an error (and so into logs).
const maxServerErrorStringBytes = 200

// sanitizeServerString makes a string received from the Keyorix server safe to put
// into an error message: control characters (CR, LF, NUL, ESC, DEL and the rest of
// the C0/C1 ranges) are dropped, invalid UTF-8 is dropped, and the result is cut to
// maxServerErrorStringBytes bytes on a rune boundary. Callers format the result
// with %q.
func sanitizeServerString(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxServerErrorStringBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// maxResponseBodyBytes caps how much of a Keyorix server response this fetcher will
// buffer during json.Decode, so a compromised/misbehaving server (or a DNS-rebound
// response) can't exhaust process memory with an oversized reply.
const maxResponseBodyBytes = 10 << 20 // 10MiB

// KeyorixFetcher reads secret values from a Keyorix server over HTTP, resolving a
// reference of the form "<environment>/<name>" (e.g. "production/db-password") to the
// secret's current value. It satisfies Fetcher. Auth is a bearer token (typically a
// machine-identity / service-account token); the token is sent on every request and
// never logged.
//
// A ref names only an environment and a secret, never a project — environment names
// are unique per-project, not globally (the same name, e.g. "production", can exist
// in many different projects). projectID pins every lookup this fetcher performs to
// the single project its token belongs to (a MachineIdentity, and so its token, is
// always scoped to exactly one project), so a same-named secret in a DIFFERENT
// project can never be resolved instead (#Bug1).
// envCacheTTL bounds how long a resolved environment name->id mapping is trusted
// before resolveEnvironmentID forces a fresh lookup, even on a cache HIT. Without
// this, a renamed-then-reused environment name (e.g. "production" moved from id 5
// to a new id 7) would resolve to the stale id for the remaining process lifetime —
// silently, since the stale id typically still exists and is still readable. This
// bounds that drift window without adding per-lookup network overhead for the
// common case of an unchanged environment.
const envCacheTTL = 10 * time.Minute

type KeyorixFetcher struct {
	baseURL   string
	token     string
	projectID uint
	hc        *http.Client
	now       func() time.Time                           // overridden in tests; real clock otherwise
	sleep     func(context.Context, time.Duration) error // the 429 wait; nil is the real wait, tests skip it

	mu          sync.Mutex
	envByName   map[string]uint // environment name -> id, within projectID; lazily populated
	envCachedAt time.Time       // when envByName was last (re)populated
}

// NewKeyorixFetcher builds a fetcher for the given Keyorix base URL (e.g.
// https://keyorix.internal), bearer token, and the numeric id of the project the
// token's machine identity belongs to. A nil-safe default HTTP client with a sane
// timeout is used.
func NewKeyorixFetcher(baseURL, token string, projectID uint) *KeyorixFetcher {
	return &KeyorixFetcher{
		baseURL:   strings.TrimRight(baseURL, "/"),
		token:     token,
		projectID: projectID,
		hc:        &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseRedirect},
		now:       time.Now,
	}
}

// refuseRedirect stops this fetcher from following any redirect: without this, a
// 3xx response from a compromised/misconfigured Keyorix server could bounce the
// bearer-token-bearing request to an internal host (e.g. cloud IMDS) at request
// time, even though baseURL itself was validated at config-load time (CWE-918).
func refuseRedirect(_ *http.Request, _ []*http.Request) error {
	return errRedirectRefused
}

// validateFetcherBaseURL checks that baseURL is a well-formed absolute http(s) URL,
// allowing http for any loopback host (not just the literal "localhost" that
// validateKeyorixURL's stricter K8SSYNC-007 rule requires at config-load time) — this
// is a redundant runtime re-check on every request, not the primary gate, and this
// package's own tests connect to httptest.NewServer's 127.0.0.1 addresses.
func validateFetcherBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid keyorix_url %q", netutil.RedactURLHost(raw))
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme != "http" || !isLoopbackHostname(u.Hostname()) {
		return fmt.Errorf("keyorix_url %q must use https (http is allowed only for a loopback host)", netutil.RedactURLHost(raw))
	}
	return nil
}

// isLoopbackHostname reports whether host is localhost or a loopback IP.
func isLoopbackHostname(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// Fetch resolves ref ("<environment>/<name>") to the secret's id and returns its
// current value.
func (f *KeyorixFetcher) Fetch(ctx context.Context, ref string) ([]byte, error) {
	v, _, err := f.FetchWithExpiry(ctx, ref)
	return v, err
}

// FetchWithExpiry is Fetch plus the secret's expiration (nil when it has none), which
// the engine uses to warn ahead of it. It satisfies ExpiryFetcher.
func (f *KeyorixFetcher) FetchWithExpiry(ctx context.Context, ref string) ([]byte, *time.Time, error) {
	env, name, err := parseRef(ref)
	if err != nil {
		return nil, nil, err
	}
	id, envID, err := f.resolveID(ctx, env, name)
	if err != nil {
		return nil, nil, err
	}
	return f.fetchValue(ctx, id, envID)
}

// parseRef splits "<environment>/<name>" into its parts. The name may itself contain
// slashes (a path-like secret name); only the first segment is the environment.
func parseRef(ref string) (env, name string, err error) {
	ref = strings.TrimSpace(ref)
	i := strings.IndexByte(ref, '/')
	if i <= 0 || i == len(ref)-1 {
		return "", "", fmt.Errorf("invalid ref %q: expected \"<environment>/<name>\"", ref)
	}
	return ref[:i], ref[i+1:], nil
}

// resolveID finds the id of the secret named name in environment env, within this
// fetcher's project, with ONE request (GET /api/v1/secrets/by-name) after the
// environment name is resolved to its id (resolveEnvironmentID, cached). It used to
// list the environment page by page and read every page, because a name listed twice
// has to be refused; the page count came from the server and the walk repeated on
// every mapping of every sync cycle (docs/adr-133-k8s-sync-resolve-secret-by-name.md).
// Now the request count of a fetch is a constant (environments, by-name, value) and
// uniqueness of (project, environment, name) among active secrets is the server's
// guarantee (partial unique index uniq_secret_nodes_project_env_name_active,
// internal/storage/factory.go ensureSecretNodeNameIndex).
//
// The scope is requested, not trusted: the answer must say it is this fetcher's
// project, envID and exactly the requested name, with a non-zero id, or the lookup
// fails closed with a plain error (never ErrUpstreamGone: a contradicting answer is
// a broken answer, not proof the secret was removed, so the synced copy stays). The
// name is compared exactly: the server trims and NFC-normalises the name it looks up,
// so a ref the server would rewrite is refused here rather than resolved to a secret
// the operator did not literally name. It is not a defence against a malicious server:
// one that controls the whole response can stamp the expected scope on anything. It
// returns the secret id and the environment id it was found under, which fetchValue
// checks again.
//
// Statuses are mapped by getJSON as for every other call: 404 is ErrUpstreamGone only
// with the server's details.reason "secret_not_found" (any other 404, such as an older
// server's route-not-found, is a plain error that removes nothing), 403 is a plain error
// that removes nothing, 409 SecretExpired/SecretSuspended wrap their sentinels, 5xx is
// ErrServerError.
func (f *KeyorixFetcher) resolveID(ctx context.Context, env, name string) (id, envID uint, err error) {
	envID, err = f.resolveEnvironmentID(ctx, env)
	if err != nil {
		return 0, 0, err
	}
	if envID == 0 {
		// Never scope a lookup to environment 0: the server would not treat it as
		// "this environment".
		return 0, 0, fmt.Errorf("environment %q: server returned an invalid id", env)
	}

	q := url.Values{}
	q.Set("name", name)
	q.Set("project_id", strconv.FormatUint(uint64(f.projectID), 10))
	q.Set("environment_id", strconv.FormatUint(uint64(envID), 10))

	var body struct {
		ID            uint   `json:"id"`
		Name          string `json:"name"`
		ProjectID     uint   `json:"project_id"`
		EnvironmentID uint   `json:"environment_id"`
	}
	if err := f.getJSON(ctx, "/api/v1/secrets/by-name?"+q.Encode(), &body); err != nil {
		return 0, 0, fmt.Errorf("look up secret %q in project %d environment %q: %w", name, f.projectID, env, err)
	}
	if body.ID == 0 {
		return 0, 0, fmt.Errorf("secret %q in environment %q: server returned an invalid id", name, env)
	}
	if body.Name != name {
		return 0, 0, fmt.Errorf("secret %q in environment %q: server answered for a differently named secret", name, env)
	}
	if body.ProjectID != f.projectID || body.EnvironmentID != envID {
		return 0, 0, fmt.Errorf("secret %q in environment %q: server answered with project %d environment %d, expected project %d environment %d",
			name, env, body.ProjectID, body.EnvironmentID, f.projectID, envID)
	}
	return body.ID, envID, nil
}

// resolveEnvironmentID resolves an environment NAME to its numeric id within this
// fetcher's fixed project (GET /api/v1/projects/{project_id}/environments — scoped to
// exactly one project, so it never has to search, or risk matching, an environment
// belonging to a different project). The full list is fetched once and cached for the
// life of the fetcher; a lookup miss triggers exactly one forced refresh (to pick up
// an environment created after the cache was first populated) before failing.
//
// A name the list does not contain is a plain error, never ErrUpstreamGone (#5596): an
// empty list, a list filtered by what the agent may see, a renamed environment and a
// typo in the mapping look the same, and the server sends no reason that tells a deleted
// environment apart. The target Secret is left as it is and the error is reported on
// every pass until the mapping or the server is fixed.
func (f *KeyorixFetcher) resolveEnvironmentID(ctx context.Context, name string) (uint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.envByName != nil && f.now().Sub(f.envCachedAt) < envCacheTTL {
		if id, ok := f.envByName[name]; ok {
			return id, nil
		}
	}
	if err := f.loadEnvironmentsLocked(ctx); err != nil {
		return 0, fmt.Errorf("resolve environment %q: %w", name, err)
	}
	if id, ok := f.envByName[name]; ok {
		return id, nil
	}
	return 0, fmt.Errorf("environment %q is not among the %d environments the server listed for project %d: "+
		"nothing was removed; check the environment name in the mapping, that the agent's machine identity may "+
		"read that environment, and that keyorix_url points at the Keyorix server", name, len(f.envByName), f.projectID)
}

// environmentListError is the plain (never ErrUpstreamGone) error for an environment
// list the agent cannot use: a 404 on the route, or a 2xx answer that is not a strictly
// shaped list. what says which; the text says what to check.
func environmentListError(what string) error {
	return errors.New("the environment list is unusable (" + what + "): nothing was removed; check that the project " +
		"in the agent config exists, that keyorix_url points at the Keyorix server (not a proxy, a login page or " +
		"another service) and that the agent and the server come from the same release")
}

// loadEnvironmentsLocked fetches every environment in this fetcher's project and
// (re)populates envByName. Caller must hold f.mu.
//
// The list is decoded strictly: data must be an object whose environments member is
// present and an array (an empty array is accepted as a list, and then no name resolves),
// and every entry must carry a non-zero ID and a non-empty Name. Any other 2xx answer (an
// HTML page, another JSON shape, a missing or null environments member) is refused with
// environmentListError and leaves the cache as it was.
func (f *KeyorixFetcher) loadEnvironmentsLocked(ctx context.Context) error {
	var body struct {
		Environments *[]struct {
			ID   uint   `json:"ID"`
			Name string `json:"Name"`
		} `json:"environments"`
	}
	path := fmt.Sprintf("/api/v1/projects/%d/environments", f.projectID)
	if err := f.get(ctx, path, &body, false); err != nil {
		if bad, ok := errors.AsType[*badResponseError](err); ok {
			err = environmentListError(bad.msg)
		}
		return fmt.Errorf("list environments in project %d: %w", f.projectID, err)
	}
	if body.Environments == nil {
		return fmt.Errorf("list environments in project %d: %w", f.projectID, environmentListError("no environments member in the answer"))
	}
	m := make(map[string]uint, len(*body.Environments))
	for _, e := range *body.Environments {
		if e.ID == 0 || e.Name == "" {
			return fmt.Errorf("list environments in project %d: %w", f.projectID, environmentListError("an entry has no id or no name"))
		}
		// The server keeps (project, name) unique, so a name listed twice is not an
		// honest answer. Taking either id could read a secret from an environment the
		// operator did not name; refuse the whole list instead.
		if _, dup := m[e.Name]; dup {
			return fmt.Errorf("list environments in project %d: an environment is listed more than once", f.projectID)
		}
		m[e.Name] = e.ID
	}
	f.envByName = m
	f.envCachedAt = f.now()
	return nil
}

// fetchValue returns the decrypted value of the secret with the given id and the
// secret's expiration (nil when it has none). The response must describe the secret
// that was asked for, in this fetcher's project and in envID: a value that arrives
// attached to a different id, project or environment is discarded, so the engine
// never writes one secret's value under another's name.
func (f *KeyorixFetcher) fetchValue(ctx context.Context, id, envID uint) ([]byte, *time.Time, error) {
	var body struct {
		Value  string `json:"value"`
		Secret struct {
			ID            uint       `json:"id"`
			ProjectID     uint       `json:"project_id"`
			EnvironmentID uint       `json:"environment_id"`
			Expiration    *time.Time `json:"expiration"`
		} `json:"secret"`
	}
	if err := f.getJSON(ctx, fmt.Sprintf("/api/v1/secrets/%d?include_value=true", id), &body); err != nil {
		return nil, nil, fmt.Errorf("read secret %d value: %w", id, err)
	}
	if s := body.Secret; s.ID != id || s.ProjectID != f.projectID || s.EnvironmentID != envID {
		return nil, nil, fmt.Errorf("read secret %d value: server answered for secret %d in project %d environment %d, expected project %d environment %d",
			id, s.ID, s.ProjectID, s.EnvironmentID, f.projectID, envID)
	}
	if body.Value == "" {
		// A missing or empty value is not a secret to sync; delivering it would
		// overwrite the synced copy with nothing.
		return nil, nil, fmt.Errorf("read secret %d value: server returned no value", id)
	}
	return []byte(body.Value), body.Secret.Expiration, nil
}

// badResponseError is a 2xx answer whose body is not the JSON envelope or data shape the
// caller expects. Its message is fixed: no server bytes reach it (#4062).
type badResponseError struct{ msg string }

func (e *badResponseError) Error() string { return e.msg }

// getJSON performs an authenticated GET on a secret route (by-name lookup, value read)
// and decodes the {"data": …} envelope into out.
func (f *KeyorixFetcher) getJSON(ctx context.Context, path string, out any) error {
	return f.get(ctx, path, out, true)
}

// get performs an authenticated GET and decodes the {"data": …} envelope into out.
// secretRoute says whether a 404 may be read as "the secret is gone" (notFoundError):
// only on the by-name lookup and the value read. On the environment list a 404 is a
// plain error whatever its body (#5592).
func (f *KeyorixFetcher) get(ctx context.Context, path string, out any, secretRoute bool) error {
	// f.baseURL is sourced from Config.KeyorixURL, already validated by
	// validateKeyorixURL at config-load time (Config.Validate) — but that validated
	// a different field read (the Config struct's own KeyorixURL), so this direct
	// read of f.baseURL is what a static analyzer needs to recognize the same
	// validation as covering this field too. Deliberately uses the more lenient
	// validateFetcherBaseURL, not validateKeyorixURL's stricter K8SSYNC-007
	// localhost-only rule -- this is a redundant defense-in-depth re-check on every
	// request, not the primary config-load gate, so it allows any loopback host
	// (matching this repo's convention elsewhere) rather than only "localhost".
	if err := validateFetcherBaseURL(f.baseURL); err != nil {
		return err
	}
	// Every call getJSON makes is a GET read, so a 429 from the per-principal rate limit
	// is waited out and the same request sent again (doWithBackoff).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Accept", "application/json")

	resp, err := doWithBackoff(ctx, f.hc, req, f.sleep)
	if err != nil {
		return classifyTransportError(err)
	}
	defer drainAndClose(resp)

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusConflict {
		if err := secretStateRefusal(resp); err != nil {
			return err
		}
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("not authorized (HTTP 401) — check the agent's token is valid and not expired or rotated: %w", ErrUnauthorized)
	}
	if resp.StatusCode == http.StatusForbidden {
		// Never ErrUpstreamGone (goneReasons has no 403 entry): the Secret stays.
		return errors.New("access denied (HTTP 403): nothing was removed; check that the agent's machine identity " +
			"still holds secrets.read on the project and environment, that its token is allowed from this network, " +
			"and that no proxy or ingress in front of Keyorix refuses the request")
	}
	if resp.StatusCode == http.StatusNotFound {
		if !secretRoute {
			return environmentListError("the server answered HTTP 404 on it")
		}
		return notFoundError(resp)
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("server returned HTTP %d: %w", resp.StatusCode, ErrServerError)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Anything that is not a 2xx (a 3xx without a usable Location included) is
		// not a response this fetcher parses.
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}

	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&env); err != nil {
		var syn *json.SyntaxError
		var typ *json.UnmarshalTypeError
		if errors.As(err, &syn) || errors.As(err, &typ) {
			return &badResponseError{msg: "decode response: malformed JSON"}
		}
		return fmt.Errorf("decode response: %w", err)
	}
	if env.Data == nil {
		return &badResponseError{msg: "empty data in response"}
	}
	// The decoders' own error texts embed the offending input (time.Time reports
	// `parsing time "<value>"`, json reports the bad number or character), so the
	// server's bytes would reach the error and the logs. Report a fixed message (#4062).
	if err := json.Unmarshal(env.Data, out); err != nil {
		return &badResponseError{msg: "decode response: data does not have the expected shape"}
	}
	return nil
}
