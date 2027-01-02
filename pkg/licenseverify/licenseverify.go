// Package licenseverify implements Keyorix's offline license validation (ADR-065, ADR-062
// Phase 2): issuing a signed token (maintainer-only, `keyorix license issue`, never wired
// into the thin CLI) and evaluating one offline against an embedded ed25519 public key
// (pkg/trust) -- the customer-facing half (`keyorix license install/status`). It is a
// public leaf package (FINISH-SPLIT step 2, docs/cli-split-inventory.md §7 PR 10) so the
// thin CLI module (cli/) can call it directly without importing internal/core,
// internal/storage, internal/config, or any cloud SDK -- the same reason pkg/trust and
// pkg/bundleverify exist. internal/license re-exports this package's API as aliases so the
// server (Gate) and the old CLI keep working unchanged.
//
// A license is a compact, signed token — base64url(payload).base64url(signature set) — that
// a deployment validates locally. There is no phone-home. The payload is strict JSON with a
// format number (LicenseFormat); the signature set (pkg/trust) names the key-id and algorithm
// of every signature over the exact payload bytes.
//
// The enforcement posture is deliberately the INVERSE of update bundles. Bundles are
// fail-CLOSED: an unverifiable bundle must never be trusted. A license is fail-SAFE: a
// missing, expired, or invalid license must never deny access to existing secrets or stop
// the server — availability is itself a security property for a secrets manager, and a
// license lapse must not brick production. So Evaluate never errors out; it degrades to
// the community baseline (no commercial features) with a reason the caller surfaces as an
// admin warning + audit event. Enforcement gates commercial features only.
package licenseverify

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// expiringSoonWindow is how long before not_after a still-valid license is flagged
// "expiring soon" so operators can renew ahead of a lapse.
const expiringSoonWindow = 30 * 24 * time.Hour

// MaxGrace caps the post-expiry grace window. Evaluate never applies more, whatever the
// caller passes, and config validation clamps a license.grace_hours above MaxGraceHours, so
// a configured century of grace cannot keep an expired licence granting (LICENSE-CLOCK-1).
const MaxGrace = 90 * 24 * time.Hour

// MaxGraceHours is MaxGrace in hours, the unit of license.grace_hours and --grace-hours.
const MaxGraceHours = int(MaxGrace / time.Hour)

// issuedAtSkew is how far the host clock may run behind a licence's issued_at before
// Evaluate treats the clock as wrong or set back. A day tolerates an issuing machine and a
// host whose clocks disagree by hours; it does not tolerate a clock set back to before the
// licence existed.
const issuedAtSkew = 24 * time.Hour

// ClockMarkSkew is how far the host clock may run behind the clock high-water mark (the
// latest time the deployment has recorded, EvaluateWithClockMark) before the clock counts as
// set back; the licence is then judged at mark - ClockMarkSkew. It is issuedAtSkew: replicas
// whose clocks disagree by up to a day each judge at their own clock.
const ClockMarkSkew = issuedAtSkew

// unboundNote is the Status.Reason text for a feature-granting licence without
// deployment_id: the verifier cannot tell one install from another for such a licence.
const unboundNote = "license is not bound to a deployment (no deployment_id): it grants its features on any install that trusts its signing key"

// Commercial feature keys gated by an offline license. These are the canonical strings that
// appear in a license's Features list and in HasFeature checks — use the constants, never
// bare strings, so the gated set stays discoverable in one place.
const (
	// FeatureAirgapUpdates gates `keyorix bundle import` — staging a signed update bundle
	// for an air-gapped rollout (ADR-064). Bundle *verification* is always free; only the
	// import (delivery) action is commercial.
	FeatureAirgapUpdates = "airgap_updates"

	// FeatureBilling gates the FinOps billing report (GET /api/v1/admin/billing/report
	// and `keyorix billing report`).
	FeatureBilling = "billing"
)

// LicenseFormat is the one licence payload format this binary reads and writes. A payload
// with any other format, no format, an unknown field or a repeated field is invalid.
const LicenseFormat = 1

// License is the signed payload. Features are commercial-feature keys this license grants.
// KeyID is not part of the payload: Issue signs with it and the signature set carries it.
type License struct {
	Format       int       `json:"format"`
	Licensee     string    `json:"licensee"`
	Plan         string    `json:"plan"`
	Features     []string  `json:"features"`
	IssuedAt     time.Time `json:"issued_at"`
	NotAfter     time.Time `json:"not_after"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	MaxSeats     int       `json:"max_seats,omitempty"`
	KeyID        string    `json:"-"`
}

// State is the evaluated license state. Only Active and ExpiringSoon grant features.
type State string

const (
	StateActive       State = "active"        // valid, in date
	StateExpiringSoon State = "expiring_soon" // valid and feature-granting, but near/just past expiry (within grace)
	StateExpired      State = "expired"       // past not_after + grace → baseline
	StateInvalid      State = "invalid"       // unparseable / bad signature / deployment mismatch → baseline
	StateNone         State = "none"          // no license installed → baseline
)

// Status is the result of evaluating a token. Features is the EFFECTIVE feature set —
// empty (community baseline) whenever the state is not feature-granting.
type Status struct {
	State        State
	Licensee     string
	Plan         string
	Features     []string
	NotAfter     time.Time
	DeploymentID string
	MaxSeats     int
	// Reason is why the licence is degraded or needs attention (for admin warning + audit):
	// set for every non-granting state, for expiring_soon, and for a granting licence that
	// is not bound to a deployment. Empty for an active, bound (or featureless) licence.
	Reason string
}

// Grants reports whether the license currently grants commercial features.
func (s Status) Grants() bool {
	return s.State == StateActive || s.State == StateExpiringSoon
}

// HasFeature reports whether feature f is granted right now. It is the single gate the rest
// of the server should call; it is false for every feature under a degraded license.
func (s Status) HasFeature(f string) bool {
	if !s.Grants() {
		return false
	}
	return slices.Contains(s.Features, f)
}

// FeatureRefusal explains why feature f is not granted, or returns "" when it is. A license
// that is in date but does not carry f is not "invalid": the text names the missing feature
// and lists what the license does grant, so the operator asks for the right one.
func (s Status) FeatureRefusal(f string) string {
	if s.HasFeature(f) {
		return ""
	}
	if !s.Grants() {
		return fmt.Sprintf("requires a valid license (current state: %s)", s.State)
	}
	granted := "no features"
	if len(s.Features) > 0 {
		granted = "only " + strings.Join(s.Features, ", ")
	}
	return fmt.Sprintf("the license in use (state: %s) does not grant the %q feature; it grants %s", s.State, f, granted)
}

// Issue marshals and signs a license into a compact token: the payload in the current
// LicenseFormat and a signature set with one Ed25519 signature by lic.KeyID. It refuses what
// Evaluate would refuse as malformed (no key-id, licensee, issued_at or not_after).
// Maintainer-only (`keyorix license issue` -- the private key is the offline license-signing
// secret; it never ships).
func Issue(lic License, priv ed25519.PrivateKey) (string, error) {
	if strings.TrimSpace(lic.KeyID) == "" {
		return "", fmt.Errorf("license: key-id is required")
	}
	if strings.TrimSpace(lic.Licensee) == "" {
		return "", fmt.Errorf("license: licensee is required")
	}
	if lic.NotAfter.IsZero() {
		return "", fmt.Errorf("license: not_after is required")
	}
	if lic.IssuedAt.IsZero() {
		return "", fmt.Errorf("license: issued_at is required")
	}
	lic.Format = LicenseFormat
	payload, err := json.Marshal(&lic)
	if err != nil {
		return "", err
	}
	set, err := trust.MarshalSignatureSet(trust.NewEd25519Signature(strings.TrimSpace(lic.KeyID), ed25519.Sign(priv, payload)))
	if err != nil {
		return "", err
	}
	return enc(payload) + "." + enc(set), nil
}

// ErrUnboundFeatures is the CheckIssuePolicy refusal for a feature-granting licence with no
// deployment_id. It is the only policy error an issuing tool may offer an opt-out for.
var ErrUnboundFeatures = errors.New("license: a licence that grants features must be bound to a deployment: set deployment_id")

// CheckIssuePolicy is the issuing policy a tool that mints licences for real deployments
// applies before signing (LICENSE-CLOCK-1). A licence that grants any commercial feature
// must name the deployment it is for: an unbound one works on every install that trusts the
// signing key. issued_at must be set and not after not_after: Evaluate's clock check reads it.
// A featureless licence grants nothing and may stay unbound. Issue itself does not apply the
// policy (tests mint unbound tokens through it); IssueChecked does.
func CheckIssuePolicy(lic License) error {
	if len(lic.Features) > 0 && strings.TrimSpace(lic.DeploymentID) == "" {
		return ErrUnboundFeatures
	}
	if lic.IssuedAt.IsZero() {
		return fmt.Errorf("license: issued_at is required")
	}
	if !lic.NotAfter.IsZero() && lic.IssuedAt.After(lic.NotAfter) {
		return fmt.Errorf("license: issued_at %s is after not_after %s",
			lic.IssuedAt.UTC().Format(time.RFC3339), lic.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// IssueChecked applies CheckIssuePolicyForKey (the issuing policy and the key's validity end, so no
// licence outlives its key), checks that priv is the private half of key (CheckSigningKey) and then
// calls Issue. It is the path an issuing tool takes (scripts/airgap-proof/airgapkit license-issue);
// it takes the key so the check cannot be left out, and a refused licence yields no token. key comes
// from LookupIssueKey; now is the time of issuance.
func IssueChecked(lic License, key trust.KeyInfo, priv ed25519.PrivateKey, now time.Time) (string, error) {
	if err := CheckIssuePolicyForKey(lic, key, now); err != nil {
		return "", err
	}
	if err := CheckSigningKey(key, priv); err != nil {
		return "", err
	}
	return Issue(lic, priv)
}

// parseToken splits and decodes a token into its raw payload bytes and its parsed signature
// set. It does not verify the signatures and does not parse the payload (parsePayload).
func parseToken(token string) (payload []byte, set *trust.SignatureSet, err error) {
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("license: malformed token (want payload.signatures)")
	}
	payload, err = dec(parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("license: decode payload: %w", err)
	}
	sigs, err := dec(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("license: decode signature: %w", err)
	}
	set, err = trust.ParseSignatureSet(sigs)
	if err != nil {
		return nil, nil, fmt.Errorf("license: signature: %w", err)
	}
	return payload, set, nil
}

// parsePayload decodes signed payload bytes strictly: the format is read first, so a newer
// licence is named as such; then the whole document is decoded refusing unknown fields,
// repeated fields (encoding/json/v2 default), case-folded names and trailing data; then
// licensee, issued_at and not_after must be set.
func parsePayload(b []byte) (*License, error) {
	var head struct {
		Format *int `json:"format"`
	}
	if err := jsonv2.Unmarshal(b, &head); err != nil {
		return nil, fmt.Errorf("license: parse payload: %w", err)
	}
	if head.Format == nil {
		return nil, fmt.Errorf("license: payload has no format field")
	}
	if *head.Format != LicenseFormat {
		return nil, fmt.Errorf("license: payload format %d is not supported by this binary (it reads format %d)", *head.Format, LicenseFormat)
	}
	var l License
	if err := jsonv2.Unmarshal(b, &l, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("license: parse payload: %w", err)
	}
	switch {
	case strings.TrimSpace(l.Licensee) == "":
		return nil, fmt.Errorf("license: payload has no licensee")
	case l.IssuedAt.IsZero():
		return nil, fmt.Errorf("license: payload has no issued_at")
	case l.NotAfter.IsZero():
		return nil, fmt.Errorf("license: payload has no not_after")
	}
	return &l, nil
}

// Evaluate validates a token offline and returns the effective Status. It NEVER returns an
// error: every failure mode (no token, bad signature, expiry, deployment mismatch) degrades
// to the community baseline with a Reason — the caller surfaces that as an admin warning and
// an audit event, but the server keeps running. deploymentID, when non-empty on both sides,
// must match (anti-copy binding); a feature-granting licence without deployment_id grants on
// any install and says so in Reason. grace is the post-expiry tolerance window, capped at
// MaxGrace. A clock more than a day before the licence's issued_at (wrong, or set back to
// revive an expired licence) degrades to the baseline as invalid; it does not stop the server.
// Evaluate has no memory of earlier times: a clock set back to any time after issued_at is
// trusted. The server passes its recorded high-water mark through EvaluateWithClockMark.
func Evaluate(token string, reg *trust.KeyRegistry, deploymentID string, now time.Time, grace time.Duration) Status {
	return EvaluateWithClockMark(token, reg, deploymentID, now, grace, time.Time{})
}

// EvaluateWithClockMark is Evaluate with the clock high-water mark: the latest time this
// deployment is known to have seen (the server keeps it in its database, internal/license
// ClockMark). A clock more than ClockMarkSkew behind mark is wrong or was set back, so the
// licence is judged at mark - ClockMarkSkew instead of the clock (decision N1 (b),
// 2026-12-25): a licence in date at that time keeps its state, one that expired by then
// stays expired, and either way Reason carries a WARNING that names the clock and the mark.
// Setting the clock back therefore never revives an expired licence, and a wrong clock
// never takes away a valid one. A zero mark (none recorded) is Evaluate. This package reads
// no storage: the caller owns the mark.
func EvaluateWithClockMark(token string, reg *trust.KeyRegistry, deploymentID string, now time.Time, grace time.Duration, mark time.Time) Status {
	return evaluate(token, reg, deploymentID, grace, Clock{Now: now, Mark: mark})
}

// evaluate is EvaluateWithClock.
func evaluate(token string, reg *trust.KeyRegistry, deploymentID string, grace time.Duration, c Clock) Status {
	now, mark := c.Now, c.Mark
	grace = min(grace, MaxGrace)
	if strings.TrimSpace(token) == "" {
		return Status{State: StateNone, Reason: "no license installed — running the community baseline"}
	}
	// at is the time the licence is judged at: the host clock, or mark - ClockMarkSkew when
	// the clock is further behind the mark than that. It is never earlier than the clock, so
	// it can only bring expiry forward, never push it back.
	at, clockNote := now, ""
	if !mark.IsZero() && now.Before(mark.Add(-ClockMarkSkew)) {
		at = mark.Add(-ClockMarkSkew)
		clockNote = fmt.Sprintf("WARNING: this host's clock (%s) is more than a day behind the latest time this deployment has recorded (%s): the clock is wrong or was set back, so the license is judged at %s; correct the clock (if the recorded time itself is wrong, see keyorix-server admin license-clock-reset)",
			now.UTC().Format(time.RFC3339), mark.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339))
	}
	// The floor is not stored in the database (F3): a clock earlier than the binary it runs in
	// is wrong whatever the mark says, so it is judged at the floor.
	if !c.Floor.IsZero() && at.Before(c.Floor) {
		at = c.Floor.UTC()
		source := c.FloorSource
		if source == "" {
			source = "the time floor"
		}
		clockNote = fmt.Sprintf("WARNING: this host's clock (%s) is earlier than %s (%s): the clock is wrong or was set back, so the license is judged at %s; correct the clock",
			now.UTC().Format(time.RFC3339), source, at.Format(time.RFC3339), at.Format(time.RFC3339))
	}

	payload, set, err := parseToken(token)
	if err != nil {
		return Status{State: StateInvalid, Reason: err.Error()}
	}
	// The signing key is judged at the same time as the licence (SECREVIEW-TAILS-JAN01-1): a
	// clock set back behind the mark or the floor must not bring back a key that has expired
	// by then, any more than the licence itself.
	if _, err := reg.VerifySetAt(trust.PurposeLicense, payload, set, at); err != nil {
		reason := "signature: " + err.Error()
		// A key refused as expired at the mark or the floor is in date by the host clock: say
		// which time it was judged at and why, as for the licence's own dates (LICENSE-KEYMARK-1).
		if clockNote != "" && errors.Is(err, trust.ErrKeyExpired) {
			reason = joinReason(reason, clockNote)
		}
		return Status{State: StateInvalid, Reason: reason}
	}
	lic, err := parsePayload(payload)
	if err != nil {
		return Status{State: StateInvalid, Reason: err.Error()}
	}

	base := Status{
		Licensee:     lic.Licensee,
		Plan:         lic.Plan,
		NotAfter:     lic.NotAfter,
		DeploymentID: lic.DeploymentID,
		MaxSeats:     lic.MaxSeats,
	}

	if lic.DeploymentID != "" {
		if deploymentID == "" {
			base.State = StateInvalid
			base.Reason = "license is bound to a specific deployment but this deployment has no deployment_id configured"
			return base
		}
		if lic.DeploymentID != deploymentID {
			base.State = StateInvalid
			base.Reason = fmt.Sprintf("license is bound to deployment %q, not this deployment", lic.DeploymentID)
			return base
		}
	}

	if !lic.IssuedAt.IsZero() && at.Before(lic.IssuedAt.Add(-issuedAtSkew)) {
		base.State = StateInvalid
		base.Reason = fmt.Sprintf("this host's clock (%s) is before the license was issued (%s): the clock is wrong or was set back; correct the clock — running the community baseline",
			now.UTC().Format(time.RFC3339), lic.IssuedAt.UTC().Format(time.RFC3339))
		return base
	}

	st := evaluateExpiry(base, lic, at, grace)
	if st.Grants() && lic.DeploymentID == "" && len(st.Features) > 0 {
		st.Reason = joinReason(st.Reason, unboundNote)
	}
	if clockNote != "" {
		st.Reason = joinReason(st.Reason, clockNote)
	}
	return st
}

// joinReason appends note to a Status.Reason, separated by "; ".
func joinReason(reason, note string) string {
	if reason == "" {
		return note
	}
	return reason + "; " + note
}

// evaluateExpiry sets the state, features and reason from not_after and the grace window.
func evaluateExpiry(base Status, lic *License, now time.Time, grace time.Duration) Status {
	switch {
	case now.After(lic.NotAfter.Add(grace)):
		base.State = StateExpired
		base.Reason = fmt.Sprintf("license expired on %s — running the community baseline", lic.NotAfter.UTC().Format(time.RFC3339))
		return base
	case now.After(lic.NotAfter):
		base.State = StateExpiringSoon
		base.Features = lic.Features
		base.Reason = fmt.Sprintf("license expired on %s and is in its grace period — renew now", lic.NotAfter.UTC().Format(time.RFC3339))
		return base
	case now.After(lic.NotAfter.Add(-expiringSoonWindow)):
		base.State = StateExpiringSoon
		base.Features = lic.Features
		base.Reason = fmt.Sprintf("license expires on %s — renew soon", lic.NotAfter.UTC().Format(time.RFC3339))
		return base
	default:
		base.State = StateActive
		base.Features = lic.Features
		return base
	}
}

// --- helpers ---

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// dec is strict: non-zero trailing bits and padding are refused, so the encoded
// characters of a token have one valid spelling. It is not a canonical-string
// check: surrounding whitespace is trimmed and the decoder skips '\r'/'\n'
// anywhere, so callers must compare decoded bytes, never token strings.
func dec(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(s))
}

// ParsePrivateKeyPEM decodes a PKCS#8 PEM (as written by `keyorix trust keygen`) into an
// ed25519 license-signing key. Maintainer-only.
func ParsePrivateKeyPEM(b []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("license: no PEM block in signing key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("license: parse signing key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("license: signing key is not ed25519 (%T)", key)
	}
	return priv, nil
}

// Gate is the server-side feature gate built from an installed license token. It evaluates
// the token freshly on every call (Evaluate is cheap — one ed25519 verify), so the reported
// state always reflects the current time without any cached-state or background-timer
// lifecycle: a license that lapses while the server runs is observed on the next call.
//
// A nil *Gate is valid and behaves as "no license installed" (community baseline) — so a
// server with no license configured needs no special-casing at call sites.
type Gate struct {
	token        atomic.Pointer[string] // swapped by SetToken (the server's licence-file reload)
	reg          *trust.KeyRegistry
	deploymentID string
	grace        time.Duration
	now          func() time.Time // injectable for tests; defaults to time.Now
	mark         func() time.Time // clock high-water mark; nil = none (Evaluate)
	floor        time.Time        // time floor (BuildTimeFloor); zero = none
	floorSource  string
}

// NewGate builds a gate over an installed token. A nil registry or empty token still yields
// a usable gate that simply evaluates to the baseline (fail-safe).
func NewGate(token string, reg *trust.KeyRegistry, deploymentID string, grace time.Duration) *Gate {
	if grace <= 0 {
		grace = DefaultGrace
	}
	g := &Gate{reg: reg, deploymentID: deploymentID, grace: grace, now: time.Now}
	g.token.Store(&token)
	return g
}

// SetToken replaces the token the gate evaluates; the next Status judges the new one. Safe
// to call while the gate is shared (the server's licence-file reload, F6).
func (g *Gate) SetToken(token string) {
	g.token.Store(&token)
}

// Token returns the token the gate evaluates now.
func (g *Gate) Token() string {
	if g == nil {
		return ""
	}
	if p := g.token.Load(); p != nil {
		return *p
	}
	return ""
}

// SetTimeFloor makes Status never judge the licence earlier than floor (EvaluateWithClock);
// source names it in the WARNING. Call it before the gate is shared.
func (g *Gate) SetTimeFloor(floor time.Time, source string) {
	g.floor, g.floorSource = floor, source
}

// SetClockMark makes Status evaluate with the clock high-water mark that mark returns
// (EvaluateWithClockMark). mark is called on every Status, so it must be cheap and must not
// block (the server's returns an in-memory value). Call it before the gate is shared.
func (g *Gate) SetClockMark(mark func() time.Time) {
	g.mark = mark
}

// Status evaluates the license against the current time. It never errors — a degraded
// license returns a baseline Status with a Reason. A nil gate reports StateNone.
func (g *Gate) Status() Status {
	if g == nil {
		return Status{State: StateNone, Reason: "no license configured — running the community baseline"}
	}
	reg := g.reg
	if reg == nil {
		reg = trust.NewRegistry()
	}
	now := time.Now
	if g.now != nil {
		now = g.now
	}
	var mark time.Time
	if g.mark != nil {
		mark = g.mark()
	}
	return EvaluateWithClock(g.Token(), reg, g.deploymentID, g.grace, Clock{Now: now(), Mark: mark, Floor: g.floor, FloorSource: g.floorSource})
}

// HasFeature reports whether commercial feature f is currently granted. This is the single
// gate the rest of the server calls before enabling a commercial-only capability; it is
// false for every feature under a degraded, expired, missing, or unconfigured license.
func (g *Gate) HasFeature(f string) bool {
	return g.Status().HasFeature(f)
}
