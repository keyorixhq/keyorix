// auditdiff_oracle_test.go -- KAUDITDIFF-1 item 3: the audit-vs-state differential
// oracle. For one request it compares the keyed row diff of the in-scope tables
// (auditdiff_snapshot_test.go) with the audit rows written during that request.
// The rule, the exempt tables and the limits are in docs/fuzzing/audit-state-diff.md.
//
// Classes: UNEXPLAINED-CHANGE, PHANTOM-AUDIT, MISSING-DENY, CHAIN-BROKEN.
//
// What this oracle does NOT verify: that an audit row's content matches the changed row
// (only presence, action, actor and a target field); changes in masked columns or exempt
// models; background jobs; effects outside the database; attribution under concurrency.
package faultops

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
)

type adClass string

const (
	adUnexplainedChange adClass = "UNEXPLAINED-CHANGE"
	adPhantomAudit      adClass = "PHANTOM-AUDIT"
	adMissingDeny       adClass = "MISSING-DENY"
	adChainBroken       adClass = "CHAIN-BROKEN"
)

// Generators of a step. Known hits are surveyed with the catalog generator only
// (TestAuditDiffSurvey's cat rows), so they suppress findings of catalog steps only.
const (
	adGenCatalog = "cat"
	adGenM1      = "m1"
)

// adStep is one request of a sequence.
type adStep struct {
	Key         string
	Gen         string // adGenCatalog, adGenM1, or empty for a planted step
	Mutating    bool
	ModelDenied bool // an independent model says this principal must be refused
	Setup       func(ctx context.Context) error
	Run         func(ctx context.Context) (opResult, error)
}

type adAuditRow struct {
	ID                uint
	EventType         string
	Success           *bool
	UserID            *uint
	MachineIdentityID *uint
	ActorType         string
	ProjectID         *uint
	SecretNodeID      *uint
	Description       string
}

func (r adAuditRow) failure() bool { return r.Success != nil && !*r.Success }

// namesActorAndAction reports rule 1's attribution part.
func (r adAuditRow) namesActorAndAction() bool {
	actor := r.UserID != nil || r.MachineIdentityID != nil || r.ActorType == "system"
	return r.EventType != "" && actor
}

type adObservation struct {
	Step       adStep
	Result     opResult
	Diff       stateDiff // in-scope only
	Audit      []adAuditRow
	ChainValid bool
	ChainNote  string
}

type adFinding struct {
	Class  adClass
	Key    string
	Event  string // PHANTOM-AUDIT only: the event type of the row that claims success
	Detail string
}

func (f adFinding) String() string { return fmt.Sprintf("%s %s: %s", f.Class, f.Key, f.Detail) }

// adStatus is the status part of an opResult detail ("HTTP 200", a gRPC code). Findings
// carry only this: the body can hold fixture secret values and TOTP URIs, which do not
// belong in CI logs or filed issues.
func adStatus(detail string) string {
	st, _, _ := strings.Cut(detail, ":")
	return firstN(st, 60)
}

// adDenyRecordRequired lists operations whose refusal must write a Success=false audit
// row. An entry is added only where the code or docs say the refusal is recorded; see
// the doc, rule 4. Empty today: Keyorix does not claim to record refusals broadly.
var adDenyRecordRequired = map[string]string{}

// adReadLikeEvent: audited for disclosure or authentication, not for a state change.
func adReadLikeEvent(t string) bool {
	if strings.HasSuffix(t, "_read") {
		return true
	}
	for _, s := range []string{".read", ".view", ".export", ".download", "login", "logout", "verify", "render", ".list", ".search"} {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}

// adClassify applies the rule to one observation. Pure: it is the unit the red proofs
// exercise directly.
func adClassify(o adObservation) []adFinding {
	var out []adFinding
	add := func(c adClass, ev, d string) { out = append(out, adFinding{c, o.Step.Key, ev, d}) }

	if !o.ChainValid {
		add(adChainBroken, "", o.ChainNote)
	}
	changed := len(o.Diff) > 0
	if changed {
		explained := false
		for _, r := range o.Audit {
			if r.namesActorAndAction() {
				explained = true
			}
		}
		if !explained && !knownUnauditedOperations[o.Step.Key] {
			add(adUnexplainedChange, "", fmt.Sprintf("in-scope rows changed (%s) with %d audit row(s), none naming actor and action; result=%q",
				o.Diff, len(o.Audit), adStatus(o.Result.Detail)))
		}
	}
	if o.Step.Mutating && !changed {
		// One finding per event type: known hits are classified per event type, so a
		// second, unregistered success row of the same request is still reported.
		seen := map[string]bool{}
		for _, r := range o.Audit {
			if r.failure() {
				continue // an explicit failure record needs no change
			}
			if adReadLikeEvent(r.EventType) || seen[r.EventType] {
				continue
			}
			seen[r.EventType] = true
			add(adPhantomAudit, r.EventType, fmt.Sprintf("audit row %d %q claims success but no in-scope row changed; result=%q", r.ID, r.EventType, adStatus(o.Result.Detail)))
		}
	}
	if o.Step.ModelDenied && !o.Result.Success {
		if _, required := adDenyRecordRequired[o.Step.Key]; required {
			has := false
			for _, r := range o.Audit {
				has = has || r.failure()
			}
			if !has {
				add(adMissingDeny, "", fmt.Sprintf("refused (%q) with no Success=false audit row; %d row(s) written", adStatus(o.Result.Detail), len(o.Audit)))
			}
		}
	}
	return out
}

// adAuditRowsSince fails on a query error: an empty result would silence PHANTOM-AUDIT
// and MISSING-DENY for the request (fail-open).
func adAuditRowsSince(w *faultWorld, sinceID uint) ([]adAuditRow, error) {
	var rows []adAuditRow
	err := w.db.Table("audit_events").Where("id > ?", sinceID).Order("id asc").
		Select("id", "event_type", "success", "user_id", "machine_identity_id", "actor_type", "project_id", "secret_node_id", "description").
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("reading audit rows: %w", err)
	}
	return rows, nil
}

// errADSetup and errADTransport mark adObserve errors where the step did not complete:
// its fixture cannot be built in this sequence state (the request was never sent), or
// the request failed in transport. The fuzzer skips such a step. Every other adObserve
// error (a panic, a failed snapshot or audit read) means the oracle could not observe a
// request that ran, and fails.
var (
	errADSetup     = errors.New("setup")
	errADTransport = errors.New("transport")
)

// adObserve runs one step against w and records what the oracle compares.
func adObserve(ctx context.Context, w *faultWorld, s adStep) (adObservation, error) {
	if s.Setup != nil {
		if err := s.Setup(ctx); err != nil {
			return adObservation{}, fmt.Errorf("%w: %w", errADSetup, err)
		}
	}
	drainAllBackgroundGoroutines()
	before, err := takeKeyedSnapshot(w.db)
	if err != nil {
		return adObservation{}, err
	}
	maxID := maxAuditEventID(w)
	var res opResult
	var runErr, panicErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicErr = fmt.Errorf("panic: %v", r)
			}
		}()
		res, runErr = s.Run(ctx)
	}()
	if panicErr != nil {
		return adObservation{}, fmt.Errorf("run: %w", panicErr)
	}
	if runErr != nil {
		return adObservation{}, fmt.Errorf("%w: %w", errADTransport, runErr)
	}
	drainAllBackgroundGoroutines()
	after, err := takeKeyedSnapshot(w.db)
	if err != nil {
		return adObservation{}, err
	}
	audit, err := adAuditRowsSince(w, maxID)
	if err != nil {
		return adObservation{}, err
	}
	o := adObservation{Step: s, Result: res, Diff: diffKeyedSnapshots(before, after).inScope(), Audit: audit}
	ver, err := w.core.VerifyAuditChain(ctx)
	switch {
	case err != nil:
		o.ChainNote = "verify error: " + err.Error()
	case !ver.Valid:
		o.ChainNote = fmt.Sprintf("first broken id=%v chained=%d unchained=%d", ver.FirstBrokenID, ver.ChainedEvents, ver.UnchainedEvents)
	default:
		o.ChainValid = true
	}
	return o, nil
}

func adMutatingKey(key string) bool {
	if rest, ok := strings.CutPrefix(key, "REST "); ok {
		m, _, _ := strings.Cut(rest, " ")
		return m != http.MethodGet && m != http.MethodHead
	}
	_, m, _ := strings.Cut(key, ".")
	for _, p := range []string{"Get", "List", "Search", "Describe", "Check", "Validate"} {
		if strings.HasPrefix(m, p) {
			return false
		}
	}
	return true
}

// adCatalogStep wraps an opCatalog operation (admin principal).
func adCatalogStep(w *faultWorld, op operation) adStep {
	var state any
	return adStep{
		Key: op.Key, Gen: adGenCatalog, Mutating: adMutatingKey(op.Key),
		Setup: func(ctx context.Context) error {
			if op.Setup == nil {
				return nil
			}
			var err error
			state, err = op.Setup(ctx, w)
			return err
		},
		Run: func(ctx context.Context) (opResult, error) { return op.Execute(ctx, w, state) },
	}
}

// adM1Step wraps a mixed-principal (principal, op, target project) triple.
func adM1Step(w *faultWorld, mw *m1World, p principalFixture, op m1Op, tp uint) adStep {
	var state any
	deny, ok := modelVerdict(p, op, mw, tp)
	return adStep{
		Key: op.key, Gen: adGenM1, Mutating: adMutatingKey(op.key), ModelDenied: ok && deny,
		Setup: func(ctx context.Context) error {
			if op.setup == nil {
				return nil
			}
			var err error
			state, err = op.setup(ctx, w, mw, tp)
			return err
		},
		Run: func(ctx context.Context) (opResult, error) { return op.execute(ctx, w, mw, p.token, tp, state) },
	}
}

// adSequence decodes fuzz bytes into steps: byte 0 -> 1..4 steps, then 3 bytes per
// step (generator+principal, op index, target project). Steps are built lazily over one
// world so each later step sees the state the earlier ones left.
func adSequence(ctx context.Context, w *faultWorld, data []byte) ([]adStep, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("input too short")
	}
	n := int(data[0])%4 + 1
	data = data[1:]
	mw, err := buildM1World(ctx, w)
	if err != nil {
		return nil, fmt.Errorf("buildM1World: %w", err)
	}
	principals, err := buildM1Principals(ctx, w, mw)
	if err != nil {
		return nil, fmt.Errorf("buildM1Principals: %w", err)
	}
	var steps []adStep
	for i := 0; i < n && len(data) >= 3; i, data = i+1, data[3:] {
		g, idx, tp := data[0], int(data[1]), uint(data[2]&1)
		if g&1 == 0 {
			// data[2]'s upper bits are unused by a catalog step: they pick the
			// 256-op page, so every op stays reachable past 256 (op_selector_test.go).
			steps = append(steps, adCatalogStep(w, opCatalog[legacyOpIndex(data[1], data[2]>>1, len(opCatalog))]))
		} else {
			p := principals[int(g>>1)%int(numPrincipalKinds)]
			steps = append(steps, adM1Step(w, mw, p, m1Ops[idx%len(m1Ops)], tp))
		}
	}
	return steps, nil
}

// adRunSequence returns every finding of data's sequence and the unregistered ones.
func adRunSequence(t *testing.T, data []byte) (all, unknown []adFinding) {
	t.Helper()
	ctx := context.Background()
	w := newFaultWorld(t, nil)
	steps, err := adSequence(ctx, w, data)
	if err != nil {
		t.Skipf("sequence not built: %v", err)
	}
	return adRunSteps(ctx, t, w, steps)
}

// adRunSteps observes steps in order over w. A step whose op key already ran earlier in
// the sequence gets no PHANTOM-AUDIT: the earlier run already stored the value, so an
// unchanged state on the repeat says nothing about the audit row (enrolling MFA twice
// leaves the presence-only TOTP column unchanged). Its other classes still apply, and
// the first run of every key is checked in full. A finding is unknown unless it is a
// surveyed catalog hit (adKnown) or a registered gate record of a refused step
// (adRefusedRecordKnown).
func adRunSteps(ctx context.Context, t *testing.T, w *faultWorld, steps []adStep) (all, unknown []adFinding) {
	t.Helper()
	ran := map[string]bool{}
	for _, s := range steps {
		o, err := adObserve(ctx, w, s)
		if err != nil {
			switch {
			case errors.Is(err, errADSetup):
			case errors.Is(err, errADTransport):
				ran[s.Key] = true // the request may have reached the server
			default:
				t.Errorf("step %s not observable: %v", s.Key, err)
				continue
			}
			t.Logf("step %s skipped: %v", s.Key, err)
			continue
		}
		repeat := ran[s.Key]
		ran[s.Key] = true
		for _, f := range adClassify(o) {
			if repeat && f.Class == adPhantomAudit {
				continue
			}
			all = append(all, f)
			if !adKnown(f, s.Gen) && !adRefusedRecordKnown(f, o.Result.Success) {
				unknown = append(unknown, f)
			}
		}
	}
	return all, unknown
}

func adHitKey(c adClass, gen, key string) string { return string(c) + "|" + gen + "|" + key }

// adKnownHit is the classification of a surveyed hit. For PHANTOM-AUDIT it names the
// event types the survey saw: a success row of any other event type on the same
// operation is still a finding.
type adKnownHit struct {
	Events []string
	Reason string
}

// adKnownHits maps "CLASS|generator|op key" to a surveyed hit. Rows are added by
// registerAuditDiffKnown from an init() in auditdiff_known_test.go.
var adKnownHits = map[string]adKnownHit{}

// registerAuditDiffKnown registers a hit of the catalog survey (single step, fresh world,
// admin principal); it suppresses findings of catalog steps only. A PHANTOM-AUDIT row
// must name its event types.
func registerAuditDiffKnown(c adClass, key string, events []string, reason string) {
	if c == adPhantomAudit && len(events) == 0 {
		panic("registerAuditDiffKnown: PHANTOM-AUDIT row without event types: " + key)
	}
	adKnownHits[adHitKey(c, adGenCatalog, key)] = adKnownHit{Events: events, Reason: reason}
}

// adKnown reports whether f, found on a step of generator gen, is a registered hit.
func adKnown(f adFinding, gen string) bool {
	h, ok := adKnownHits[adHitKey(f.Class, gen, f.Key)]
	if !ok {
		return false
	}
	return f.Class != adPhantomAudit || slices.Contains(h.Events, f.Event)
}

func adSortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
