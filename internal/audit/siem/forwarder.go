// Package siem forwards Keyorix audit events to external SIEM systems.
//
// It supports Splunk HEC, Datadog Logs intake, and a generic authenticated
// webhook. Forwarding is asynchronous and best-effort: Forward enqueues onto a
// bounded buffer and returns immediately, so a slow or unreachable SIEM never
// blocks or fails an audited operation. A small bounded pool of workers (see
// numWorkers) delivers concurrently, so an ordinary SLOW (not down) SIEM
// endpoint doesn't serialize the whole system's audit-forward throughput
// behind one request/response round trip. If the buffer is full, events are
// dropped (and counted, with the event's ID/type logged for forensic
// backfill) rather than applying backpressure to the request path.
//
// SECURITY: audit events carry no plaintext secret values (the value diff is a
// {"changed":true} marker only — see internal/core/audit_diff.go), so an audit
// payload is safe to ship off-box.
package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/keyorixhq/keyorix/internal/netutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// dialResolve resolves an Endpoint hostname to its IP addresses for the
// dial-time SSRF re-check (see newForwarder) -- a var (like internal/dynamic's
// identically-shaped dialResolve, and evidencesink/notifychan's lookupIPAddr)
// so tests can substitute a fake resolver to simulate a DNS-rebinding target
// without a real DNS query.
var dialResolve netutil.Resolver = netutil.DefaultResolver

// isLoopbackHost reports whether host names the local machine -- "localhost"
// or a literal loopback IP. Mirrors evidencesink/notifychan's identically-
// named helper: a SIEM collector, like a webhook/evidence receiver, is an
// operator-configured EXTERNAL endpoint (not a backend-infrastructure admin
// DSN like the dynamic-secrets Postgres/MySQL/Mongo/Redis connections, where
// even loopback is refused) -- a local receiver is a legitimate dev/test
// target for this class of destination.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// isDisallowedIP reports whether ip is refused as a SIEM-forwarder target: the
// shared webhook-tier SSRF policy (netutil.IsPrivateOrLinkLocalExceptLoopback) —
// every private/link-local/IMDS/CGNAT range the backend tier refuses, in every
// embedded-IPv4 IPv6 encoding (NAT64 well-known/local-use, IPv4-compatible,
// 6to4, Teredo), with loopback permitted (a SIEM collector, like a webhook /
// evidence receiver, is an operator-configured endpoint that may legitimately
// run on the local host during dev/test -- see isLoopbackHost above -- unlike a
// backend admin DSN, which is the deployment's own services).
//
// Delegating to the shared predicate (rather than the hand-rolled stdlib
// classify + embedded decode this used to carry) keeps all three webhook-tier
// guards on ONE policy definition, and in particular adds RFC-6598 CGNAT
// 100.64.0.0/10 (Alibaba cloud IMDS 100.100.100.200), which stdlib
// ip.IsPrivate() does not cover. Reachable through this forwarder's own
// dial-time Disallow policy (newForwarder wires isDisallowedIP directly into
// netutil.Dialer), not merely a register-time convenience check.
func isDisallowedIP(ip net.IP) bool {
	return netutil.IsPrivateOrLinkLocalExceptLoopback(ip)
}

// DialDisallowed reports whether the SIEM forwarder's dial-time egress policy
// refuses ip. It is the same predicate newForwarder wires into netutil.Dialer
// (isDisallowedIP), exported read-only so an external parity check
// (internal/netutil's FuzzSSRFGuardDifferential) can compare this package's real
// policy against netutil's and internal/core's own guards. It is pure: it
// grants nothing and changes no state.
func DialDisallowed(ip net.IP) bool {
	return isDisallowedIP(ip)
}

// refuseRedirect blocks a redirect to a different host or an https->http downgrade.
// The SIEM auth rides in custom headers (DD-API-KEY, Splunk token) that Go does NOT
// strip on a cross-host redirect, so a compromised/misconfigured intake endpoint
// returning a 30x could otherwise bounce the credential-bearing request to an
// attacker-controlled or internal host (token exfil / SSRF).
func refuseRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= maxRedirectHops {
		return fmt.Errorf("siem: refusing redirect after %d hops", len(via))
	}
	prev := via[len(via)-1]
	if req.URL.Host != prev.URL.Host {
		return fmt.Errorf("siem: refusing cross-host redirect to %q", req.URL.Host)
	}
	if prev.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("siem: refusing https->%s redirect", req.URL.Scheme)
	}
	return nil
}

// Provider identifies the destination SIEM format.
type Provider string

const (
	ProviderSplunk  Provider = "splunk"
	ProviderDatadog Provider = "datadog"
	ProviderWebhook Provider = "webhook"
)

// Config configures a Forwarder.
type Config struct {
	Enabled            bool
	Provider           Provider
	Endpoint           string // full destination URL (e.g. Splunk HEC collector URL)
	Token              string // HEC token / DD-API-KEY / bearer token
	InsecureSkipVerify bool   // skip TLS verification (self-signed SIEM endpoints)
	// SpoolDir, when set, enables a durable on-disk backlog: an event that would
	// otherwise be dropped (full queue) or fail after retries is persisted here and
	// replayed until the SIEM accepts it, so a sustained outage no longer silently
	// loses the off-box copy. Empty = best-effort only (the prior behaviour).
	SpoolDir string
	// AllowPrivateNetworkTarget opts Endpoint out of the SSRF guard -- a
	// SEPARATE decision from InsecureSkipVerify (#130). False by default:
	// Endpoint's resolved host must not be private/link-local/IMDS (loopback
	// exempt -- see isLoopbackHost/isDisallowedIP).
	AllowPrivateNetworkTarget bool
	// AllowInsecureTransport permits a plaintext (http://) Endpoint. False by
	// default: Endpoint must be https unless it targets loopback. Every use of
	// this opt-out is logged (2d) -- see netutil.Guard.RequireTLS.
	AllowInsecureTransport bool
}

// queueSize bounds in-flight events; httpTimeout bounds a single delivery.
const (
	queueSize   = 1024
	httpTimeout = 5 * time.Second
	// A transient failure (5xx/429/transport) is retried with exponential backoff so a
	// brief SIEM outage doesn't silently lose an audit event. 4 attempts at a 500ms
	// base ≈ 0.5s+1s+2s of backoff before giving up.
	maxAttempts        = 4
	defaultBaseBackoff = 500 * time.Millisecond
	// numWorkers bounds delivery concurrency (#199). A single strictly-serial worker
	// meant an ordinary SLOW (not even down) SIEM endpoint — worst case ~4 attempts x
	// 5s timeout + backoff, ≈23.5s per event — throttled the entire system's audit-
	// forward throughput to roughly one event per round trip, making silent
	// queue-overflow drops plausible under normal audited-API volume. A small bounded
	// pool multiplies throughput without letting a wedged endpoint spawn unbounded
	// concurrent connections.
	numWorkers = 4
)

// Forwarder ships audit events to a configured SIEM asynchronously.
type Forwarder struct {
	cfg         Config
	client      *http.Client
	queue       chan *models.AuditEvent
	baseBackoff time.Duration
	closing     chan struct{} // closed by Close to abort in-flight retry backoff
	closeOnce   sync.Once
	wg          sync.WaitGroup
	spool       *spool // nil unless Config.SpoolDir is set

	mu      sync.Mutex
	dropped int64
}

// New validates cfg and starts the background delivery worker. It returns
// (nil, nil) when SIEM forwarding is disabled, so callers can wire it
// unconditionally.
func New(cfg Config) (*Forwarder, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	return newForwarder(cfg, defaultBaseBackoff)
}

// newForwarder is the constructor with an injectable retry backoff so tests don't
// sleep for real seconds. New is the production entry point.
func newForwarder(cfg Config, baseBackoff time.Duration) (*Forwarder, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("siem: endpoint is required when enabled")
	}
	switch cfg.Provider {
	case ProviderSplunk, ProviderDatadog, ProviderWebhook:
	default:
		return nil, fmt.Errorf("siem: unknown provider %q (want splunk|datadog|webhook)", cfg.Provider)
	}

	// 2b/2d: route every outbound SIEM connection through the shared egress
	// guard instead of a bare http.Transport -- before this, the SIEM
	// forwarder had NO SSRF or TLS enforcement of any kind (unlike the
	// dynamic-secrets Postgres/MySQL admin DSNs, or notifychan/evidencesink's
	// webhook targets), so an operator-configured Endpoint pointing at a
	// private/internal host, or using plain http://, went through completely
	// unchecked. A malformed Endpoint (e.g. one url.Parse itself rejects,
	// like an embedded control character) is intentionally NOT treated as a
	// construction-time error here: buildRequest/send already surface that
	// failure via http.NewRequestWithContext at send time, and duplicating
	// the check here would only change WHEN the (unavoidable) error appears,
	// not whether the SIEM forwarder is safe.
	guard := netutil.Guard{AllowInsecureTransport: cfg.AllowInsecureTransport, InsecureTransportKey: "audit.siem.insecure_allow_plaintext_siem_transport"}
	if u, perr := url.Parse(cfg.Endpoint); perr == nil {
		tlsSatisfied := u.Scheme == "https" || isLoopbackHost(u.Hostname())
		if err := guard.RequireTLS(tlsSatisfied, "siem endpoint", netutil.RedactURLHost(cfg.Endpoint)); err != nil {
			return nil, err
		}
	}

	transport := &http.Transport{}
	if !cfg.AllowPrivateNetworkTarget {
		guard.Dial = netutil.Dialer{Disallow: isDisallowedIP, Resolve: dialResolve}
		transport.DialContext = guard.Dial.DialContext
	}
	if cfg.InsecureSkipVerify {
		log.Printf("WARNING: SIEM forwarder %q has TLS verification disabled (insecure_skip_verify); do not use in production", netutil.RedactURLHost(cfg.Endpoint))
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- NOSONAR go:S4830 go:S5527: InsecureSkipVerify is an explicit operator opt-in, guarded by config flag and WARNING log
	}
	f := &Forwarder{
		cfg:         cfg,
		client:      &http.Client{Timeout: httpTimeout, Transport: transport, CheckRedirect: refuseRedirect},
		queue:       make(chan *models.AuditEvent, queueSize),
		baseBackoff: baseBackoff,
		closing:     make(chan struct{}),
	}
	if cfg.SpoolDir != "" {
		sp, serr := newSpool(cfg.SpoolDir, defaultReplayInterval, func(ctx context.Context, e *models.AuditEvent) error {
			_, err := f.send(ctx, e)
			return err
		})
		if serr != nil {
			return nil, serr
		}
		f.spool = sp
	}
	f.wg.Add(numWorkers)
	for range numWorkers {
		go f.worker()
	}
	return f, nil
}

// Forward enqueues an event for delivery. Non-blocking: if the buffer is full
// the event is dropped and counted (Dropped), never blocking the caller.
func (f *Forwarder) Forward(event *models.AuditEvent) {
	if f == nil || event == nil {
		return
	}
	select {
	case f.queue <- event:
	default:
		// Queue full (a wedged/slow SIEM). Persist to the durable spool if configured so
		// the event is replayed later; otherwise fall back to a counted, logged drop.
		if f.spool != nil {
			f.spool.add(event)
			return
		}
		f.mu.Lock()
		f.dropped++
		dropped := f.dropped
		f.mu.Unlock()
		siemForwards.WithLabelValues(outcomeDropped).Inc()
		// Log the event's ID/EventType (matching the "failed" path's logging), not just
		// a running counter — without them a lost event can never be identified for
		// forensic backfill from the durable DB audit trail (#199).
		log.Printf("siem: audit forward queue full, dropped event %d (type %q, total dropped: %d)", event.ID, event.EventType, dropped)
	}
}

// Dropped returns the number of events dropped due to a full queue.
func (f *Forwarder) Dropped() int64 {
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped
}

// Close stops accepting events and waits for the in-flight queue to drain, abandoning
// any in-flight retry backoff so shutdown stays bounded. Idempotent.
func (f *Forwarder) Close() {
	if f == nil {
		return
	}
	f.closeOnce.Do(func() {
		close(f.closing)
		close(f.queue)
	})
	f.wg.Wait()
	f.spool.close() // nil-safe; stops the replay loop
}

func (f *Forwarder) worker() {
	defer f.wg.Done()
	for event := range f.queue {
		f.deliver(event)
	}
}

// deliver forwards one event, retrying transient failures with exponential backoff up
// to maxAttempts and recording the terminal outcome. A permanent failure (4xx) is not
// retried; backoff is abandoned promptly when closing so shutdown stays bounded.
func (f *Forwarder) deliver(event *models.AuditEvent) {
	backoff := f.baseBackoff
	for attempt := 1; ; attempt++ {
		retryable, err := f.send(context.Background(), event)
		if err == nil {
			siemForwards.WithLabelValues(outcomeDelivered).Inc()
			return
		}
		if !retryable || attempt >= maxAttempts {
			siemForwards.WithLabelValues(outcomeFailed).Inc()
			log.Printf("siem: failed to forward audit event %d after %d attempt(s): %v", event.ID, attempt, err)
			// Persist to the durable spool (if configured) so the off-box copy survives
			// a SIEM outage longer than the in-memory retry budget.
			if f.spool != nil {
				f.spool.add(event)
			}
			return
		}
		siemRetries.Inc()
		select {
		case <-time.After(backoff):
		case <-f.closing:
			siemForwards.WithLabelValues(outcomeFailed).Inc()
			log.Printf("siem: forward of audit event %d abandoned on shutdown after %d attempt(s): %v", event.ID, attempt, err)
			if f.spool != nil {
				f.spool.add(event)
			}
			return
		}
		backoff *= 2
	}
}

// eventPayload is the stable, snake_case wire shape sent to SIEMs. AuditEvent
// has no JSON tags, so we never marshal the model directly.
type eventPayload struct {
	ID             uint            `json:"id"`
	EventType      string          `json:"event_type"`
	Timestamp      string          `json:"timestamp"`
	UserID         *uint           `json:"user_id,omitempty"`
	ProjectID      *uint           `json:"project_id,omitempty"`
	SecretID       *uint           `json:"secret_id,omitempty"`
	Description    string          `json:"description"`
	IPAddress      string          `json:"ip_address,omitempty"`
	ActorType      string          `json:"actor_type,omitempty"`
	Success        bool            `json:"success"`
	Diff           json.RawMessage `json:"diff,omitempty"`
	Impersonation  bool            `json:"impersonation,omitempty"`
	ImpersonatedBy *uint           `json:"impersonated_by,omitempty"`
	ActingAs       *uint           `json:"acting_as,omitempty"`
	// Tamper-evidence chain links (ADR-029). Exporting them lets a downstream SIEM
	// re-link the chain and detect a dropped/forged/reordered event — without them an
	// export consumer cannot tell a gap (a lost event) from a contiguous stream.
	EntryHash string `json:"entry_hash,omitempty"`
	PrevHash  string `json:"prev_hash,omitempty"`
	// HashVersion and MachineIdentityID are hash inputs from version 3 on (ADR-029
	// amendment): hash_version selects the encoding (absent = a legacy row) and v3
	// hashes machine_identity_id, so the export API carries both too.
	HashVersion       *int16 `json:"hash_version,omitempty"`
	MachineIdentityID *uint  `json:"machine_identity_id,omitempty"`
	// RequestID is the server's id of the request that wrote the event (advisory,
	// outside the hash chain). The SIEM's copy is the off-box record of the value at
	// write time (docs/specs/audit-request-id.md §5).
	RequestID *string `json:"request_id,omitempty"`
}

func toPayload(e *models.AuditEvent) eventPayload {
	success := true
	if e.Success != nil {
		success = *e.Success
	}
	p := eventPayload{
		ID:                e.ID,
		EventType:         e.EventType,
		Timestamp:         e.EventTime.UTC().Format(time.RFC3339),
		UserID:            e.UserID,
		ProjectID:         e.ProjectID,
		SecretID:          e.SecretNodeID,
		Description:       e.Description,
		IPAddress:         e.IPAddress,
		ActorType:         e.ActorType,
		Success:           success,
		Impersonation:     e.Impersonation,
		ImpersonatedBy:    e.ImpersonatedBy,
		ActingAs:          e.ActingAs,
		EntryHash:         e.EntryHash,
		PrevHash:          e.PrevHash,
		HashVersion:       e.HashVersion,
		MachineIdentityID: e.MachineIdentityID,
		RequestID:         e.RequestID,
	}
	if e.Diff != "" {
		p.Diff = json.RawMessage(e.Diff)
	}
	return p
}

// buildRequest produces the provider-specific HTTP request body + headers.
func (f *Forwarder) buildRequest(ctx context.Context, e *models.AuditEvent) (*http.Request, error) {
	payload := toPayload(e)
	var body []byte
	var err error
	headers := map[string]string{"Content-Type": "application/json"}

	switch f.cfg.Provider {
	case ProviderSplunk:
		// Splunk HEC event envelope.
		body, err = json.Marshal(map[string]any{
			"time":       e.EventTime.UTC().Unix(),
			"source":     "keyorix",
			"sourcetype": "keyorix:audit",
			"event":      payload,
		})
		headers["Authorization"] = "Splunk " + f.cfg.Token
	case ProviderDatadog:
		// Datadog Logs intake: enrich with ddsource/service for routing.
		body, err = json.Marshal(map[string]any{
			"ddsource": "keyorix",
			"service":  "keyorix",
			"message":  e.Description,
			"audit":    payload,
		})
		headers["DD-API-KEY"] = f.cfg.Token
	default: // webhook
		body, err = json.Marshal(payload)
		if f.cfg.Token != "" {
			headers["Authorization"] = "Bearer " + f.cfg.Token
		}
	}
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// redactEndpointErr strips the endpoint URL out of a request-build or transport
// error. net/http's *url.Error embeds the full URL (query token and fragment
// included; only the password is masked), and url.Parse errors quote fragments of
// it. The result names the destination by scheme+host and still unwraps to the
// underlying failure.
func (f *Forwarder) redactEndpointErr(err error) error {
	return fmt.Errorf("siem endpoint %s: %w", netutil.RedactURLHost(f.cfg.Endpoint), netutil.RedactErrorURLs(err))
}

// send forwards the event once. retryable reports whether a non-nil err is transient
// (a 5xx, 429, or transport/timeout error) and worth retrying; a 4xx or a payload-build
// error is permanent.
func (f *Forwarder) send(ctx context.Context, e *models.AuditEvent) (retryable bool, err error) {
	req, err := f.buildRequest(ctx, e)
	if err != nil {
		return false, f.redactEndpointErr(err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return true, f.redactEndpointErr(err) // transport / timeout — transient
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// A 2xx status line is not an acknowledgement (INV-SIEM-spool-drop-needs-ack):
		// read the answer to its end, bounded, and judge status and body per provider.
		if !f.acknowledged(resp) {
			// Fixed text on purpose: the answer body is never echoed into errors or logs.
			return true, errors.New("siem endpoint answer not acknowledged")
		}
		return false, nil
	}
	retryable = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
	return retryable, fmt.Errorf("siem endpoint returned %s", strings.TrimSpace(resp.Status))
}

// maxRedirectHops is the number of requests (the original plus followed
// redirects) after which a further redirect is refused. A custom CheckRedirect
// replaces net/http's own hop limit, so it has to be enforced here.
const maxRedirectHops = 3

// ackReadCap bounds the answer body read for the acknowledgement decision.
const ackReadCap = 64 << 10

// ackDrainCap bounds how much of a longer webhook answer is read past ackReadCap
// to confirm the body arrives completely. The client asks for gzip itself and
// inflates transparently, so both caps count INFLATED bytes (decompression-bomb
// bound). An answer still going beyond the drain cap cannot be confirmed
// complete and is not an acknowledgement (retryable).
const ackDrainCap = 4 << 20

// acknowledged reports whether a 2xx response is the provider's acknowledgement.
// It reads the body to its end (bounded); a read error, reset or short body
// (Content-Length mismatch) is never an acknowledgement.
//
// Rules (INV-SIEM-spool-drop-needs-ack; vendor sources in that file):
//   - Splunk HEC: HTTP 200 and a JSON object whose "code" is the number 0
//     (the "text" field is not compared). Proves a HEC endpoint answered, not that
//     the event was indexed (without indexer acknowledgement a 200 only means the
//     data looked valid).
//   - Datadog Logs intake: HTTP 200 (v1) or 202 (v2) and an empty JSON object.
//     The endpoint path is operator-configured, so both are accepted. Proves
//     acceptance for processing, not storage.
//   - Webhook: any 2xx whose body was read to its end without error (and within
//     the drain cap); the operator's own endpoint has no documented body.
func (f *Forwarder) acknowledged(resp *http.Response) bool {
	body, err := io.ReadAll(io.LimitReader(resp.Body, ackReadCap+1))
	if err != nil {
		return false
	}
	over := len(body) > ackReadCap
	switch f.cfg.Provider {
	case ProviderSplunk:
		if over || resp.StatusCode != http.StatusOK {
			return false
		}
		// Strict decode: any value of "code" that is not a number (including a
		// duplicate key whose other value is a string or object) is a decode
		// error and not an acknowledgement, whichever value comes last.
		var v struct {
			Code *float64 `json:"code"` // a null or absent code must not read as 0
		}
		if json.Unmarshal(body, &v) != nil || v.Code == nil {
			return false
		}
		return *v.Code == 0
	case ProviderDatadog:
		if over || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted) {
			return false
		}
		var m map[string]json.RawMessage
		return json.Unmarshal(body, &m) == nil && m != nil && len(m) == 0
	default: // webhook
		if over {
			n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, ackDrainCap+1))
			if err != nil || n > ackDrainCap {
				return false
			}
		}
		return true
	}
}
