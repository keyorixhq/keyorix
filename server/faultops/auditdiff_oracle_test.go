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
	"fmt"
	"net/http"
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

// adStep is one request of a sequence.
type adStep struct {
	Key         string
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
	Detail string
}

func (f adFinding) String() string { return fmt.Sprintf("%s %s: %s", f.Class, f.Key, f.Detail) }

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
	add := func(c adClass, d string) { out = append(out, adFinding{c, o.Step.Key, d}) }

	if !o.ChainValid {
		add(adChainBroken, o.ChainNote)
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
			add(adUnexplainedChange, fmt.Sprintf("in-scope rows changed (%s) with %d audit row(s), none naming actor and action; result=%q",
				o.Diff, len(o.Audit), o.Result.Detail))
		}
	}
	if o.Step.Mutating && !changed {
		for _, r := range o.Audit {
			if (r.Success == nil || !*r.Success) && r.Success != nil {
				continue // an explicit failure record needs no change
			}
			if adReadLikeEvent(r.EventType) {
				continue
			}
			add(adPhantomAudit, fmt.Sprintf("audit row %d %q claims success but no in-scope row changed; result=%q", r.ID, r.EventType, o.Result.Detail))
			break
		}
	}
	if o.Step.ModelDenied && !o.Result.Success {
		if _, required := adDenyRecordRequired[o.Step.Key]; required {
			has := false
			for _, r := range o.Audit {
				has = has || r.failure()
			}
			if !has {
				add(adMissingDeny, fmt.Sprintf("refused (%q) with no Success=false audit row; %d row(s) written", o.Result.Detail, len(o.Audit)))
			}
		}
	}
	return out
}

func adAuditRowsSince(w *faultWorld, sinceID uint) []adAuditRow {
	var rows []adAuditRow
	w.db.Table("audit_events").Where("id > ?", sinceID).Order("id asc").
		Select("id", "event_type", "success", "user_id", "machine_identity_id", "actor_type", "project_id", "secret_node_id", "description").
		Find(&rows)
	return rows
}

// adObserve runs one step against w and records what the oracle compares.
func adObserve(ctx context.Context, w *faultWorld, s adStep) (adObservation, error) {
	if s.Setup != nil {
		if err := s.Setup(ctx); err != nil {
			return adObservation{}, fmt.Errorf("setup: %w", err)
		}
	}
	drainAllBackgroundGoroutines()
	before, err := takeKeyedSnapshot(w.db)
	if err != nil {
		return adObservation{}, err
	}
	maxID := maxAuditEventID(w)
	var res opResult
	var runErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				runErr = fmt.Errorf("panic: %v", r)
			}
		}()
		res, runErr = s.Run(ctx)
	}()
	if runErr != nil {
		return adObservation{}, fmt.Errorf("run: %w", runErr)
	}
	drainAllBackgroundGoroutines()
	after, err := takeKeyedSnapshot(w.db)
	if err != nil {
		return adObservation{}, err
	}
	o := adObservation{Step: s, Result: res, Diff: diffKeyedSnapshots(before, after).inScope(), Audit: adAuditRowsSince(w, maxID)}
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
		Key: op.Key, Mutating: adMutatingKey(op.Key),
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
		Key: op.key, Mutating: adMutatingKey(op.key), ModelDenied: ok && deny,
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
			steps = append(steps, adCatalogStep(w, opCatalog[idx%len(opCatalog)]))
		} else {
			p := principals[int(g>>1)%int(numPrincipalKinds)]
			steps = append(steps, adM1Step(w, mw, p, m1Ops[idx%len(m1Ops)], tp))
		}
	}
	return steps, nil
}

// adRunSequence returns every unregistered finding of data's sequence.
func adRunSequence(t *testing.T, data []byte) (all, unknown []adFinding) {
	t.Helper()
	ctx := context.Background()
	w := newFaultWorld(t, nil)
	steps, err := adSequence(ctx, w, data)
	if err != nil {
		t.Skipf("sequence not built: %v", err)
	}
	for _, s := range steps {
		o, err := adObserve(ctx, w, s)
		if err != nil {
			t.Logf("step %s skipped: %v", s.Key, err)
			continue
		}
		for _, f := range adClassify(o) {
			all = append(all, f)
			if _, known := adKnownHits[adHitKey(f.Class, f.Key)]; !known {
				unknown = append(unknown, f)
			}
		}
	}
	return all, unknown
}

func adHitKey(c adClass, key string) string { return string(c) + "|" + key }

// adKnownHits maps "CLASS|op key" to the classification and reason of a surveyed hit.
// Rows are added by registerAuditDiffKnown from an init() in auditdiff_known_test.go.
var adKnownHits = map[string]string{}

func registerAuditDiffKnown(c adClass, key, reason string) { adKnownHits[adHitKey(c, key)] = reason }

func adSortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
