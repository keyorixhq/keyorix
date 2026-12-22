package sdkdiff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Finding classes.
const (
	SDKDiverges    = "SDK-DIVERGES"    // same intent, different wire request or error mapping
	ServerDiverges = "SERVER-DIVERGES" // identical wire requests, different state/audit/status
	Artefact       = "ARTEFACT"        // harness noise, or equal to the control-vs-reference noise
)

// StepObs is what one leg observed for one step.
type StepObs struct {
	Op        string
	Delegated bool      // the SDK has no such operation: the raw leg executed it
	Class     string    // ok | auth | forbidden | not_found | conflict | validation | other
	Status    int       // HTTP status of the intent request
	Mutating  []WireReq // all non-GET requests of the step, in order
	Final     WireReq   // the last request of the step (the intent request)
	Shape     string    // response shape of the intent request
	ValueSha  string    // getSecret: short hash of the value the client handed back ("" otherwise)
	Count     int       // listSecrets: number of secrets the client handed back
}

// Observation is one leg's complete result for one sequence.
type Observation struct {
	Leg     string
	Steps   []StepObs
	State   string   // canonical JSON of the final state, masks applied
	Audit   []string // audit entries after the sequence, masks applied
	Skipped string   // non-empty: leg did not run (reason)
}

// Finding is one difference between a leg and the reference leg.
type Finding struct {
	Class  string
	Leg    string
	Step   int // -1 for state/audit
	Kind   string
	Detail string
}

// Key identifies a finding independent of the leg that produced it, so the
// same difference seen against the control is recognised as noise.
func (f Finding) Key() string { return fmt.Sprintf("%d|%s|%s", f.Step, f.Kind, f.Detail) }

func (f Finding) String() string {
	return fmt.Sprintf("%s leg=%s step=%d %s: %s", f.Class, f.Leg, f.Step, f.Kind, f.Detail)
}

// Compare diffs obs against ref. control is a second run of the reference leg
// (same sequence, fresh world); a difference that also appears between ref and
// control is harness or server noise and is downgraded to ARTEFACT.
func Compare(ref, obs, control Observation) []Finding {
	if obs.Skipped != "" || ref.Skipped != "" {
		return nil
	}
	noise := map[string]bool{}
	if control.Skipped == "" {
		for _, f := range diff(ref, control) {
			noise[f.Key()] = true
		}
	}
	fs := diff(ref, obs)
	for i := range fs {
		if noise[fs[i].Key()] {
			fs[i].Class = Artefact
		}
	}
	return fs
}

func diff(ref, obs Observation) []Finding {
	var out []Finding
	add := func(class string, step int, kind, detail string) {
		out = append(out, Finding{Class: class, Leg: obs.Leg, Step: step, Kind: kind, Detail: detail})
	}
	if len(ref.Steps) != len(obs.Steps) {
		add(Artefact, -1, "step-count", fmt.Sprintf("%d vs %d", len(ref.Steps), len(obs.Steps)))
		return out
	}
	wireSame, refused := true, false
	for i := range ref.Steps {
		a, b := ref.Steps[i], obs.Steps[i]
		if b.Delegated {
			// raw executed it in this leg too: any difference is not the SDK's
			if a.Class != b.Class || a.Status != b.Status {
				add(ServerDiverges, i, "delegated-status", fmt.Sprintf("%s: %s/%d vs %s/%d", a.Op, a.Class, a.Status, b.Class, b.Status))
			}
			continue
		}
		if b.Final == (WireReq{}) && len(b.Mutating) == 0 && a.Class == b.Class && a.Class != "ok" {
			// the SDK refused client-side (its name lookup found nothing, or it
			// declined to build the request) and reports the same outcome class as
			// the server's refusal: there is no intent request to compare, and the
			// server's record of the refused attempt is not a state difference
			refused = true
			continue
		}
		if !equalWire(a.Mutating, b.Mutating) {
			wireSame = false
			add(SDKDiverges, i, "wire-request", describeWire(a.Op, a.Mutating, b.Mutating))
		}
		af, bf := a.Final, b.Final
		af.Status, bf.Status = 0, 0
		if af != bf && equalWire(a.Mutating, b.Mutating) {
			wireSame = false
			add(SDKDiverges, i, "wire-intent", fmt.Sprintf("%s: %+v vs %+v", a.Op, af, bf))
		} else if af == bf && a.Final.Status != b.Final.Status {
			add(ServerDiverges, i, "status", fmt.Sprintf("%s: same request, status %d vs %d", a.Op, a.Final.Status, b.Final.Status))
		}
		if a.Class != b.Class {
			add(SDKDiverges, i, "error-mapping", fmt.Sprintf("%s: ref %s(%d) vs leg %s(%d)", a.Op, a.Class, a.Status, b.Class, b.Status))
		}
		if a.ValueSha != b.ValueSha || a.Count != b.Count {
			// what the SDK decoded from the response, against what the raw client read
			add(SDKDiverges, i, "read-result", fmt.Sprintf("%s: value_sha %q vs %q, count %d vs %d", a.Op, a.ValueSha, b.ValueSha, a.Count, b.Count))
		}
		if a.Shape != b.Shape && a.Final == b.Final {
			add(ServerDiverges, i, "response-shape", fmt.Sprintf("%s: %s vs %s", a.Op, a.Shape, b.Shape))
		}
	}
	if ref.State != obs.State {
		class := ServerDiverges
		if !wireSame {
			class = SDKDiverges // derived from a different request
		}
		add(class, -1, "final-state", sha(ref.State)+" vs "+sha(obs.State)+"\n  ref: "+ref.State+"\n  leg: "+obs.State)
	}
	ra, oa := ref.Audit, obs.Audit
	if refused {
		ra, oa = successful(ra), successful(oa) // refused attempts never reached the server in the SDK leg
	}
	if strings.Join(ra, "\n") != strings.Join(oa, "\n") {
		class := ServerDiverges
		if !wireSame {
			class = SDKDiverges
		}
		add(class, -1, "audit", "ref: "+strings.Join(ra, ",")+" | leg: "+strings.Join(oa, ","))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Step < out[j].Step })
	return out
}

// successful drops the audit entries of failed operations ("ok=false").
func successful(a []string) []string {
	var o []string
	for _, e := range a {
		if !strings.Contains(e, "/ok=false/") {
			o = append(o, e)
		}
	}
	return o
}

func equalWire(a, b []WireReq) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func describeWire(op string, a, b []WireReq) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s: ref %d request(s), leg %d", op, len(a), len(b))
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] == b[i] {
			continue
		}
		if a[i].Method != b[i].Method || a[i].Path != b[i].Path {
			fmt.Fprintf(&sb, "; #%d target %s %s vs %s %s", i, a[i].Method, a[i].Path, b[i].Method, b[i].Path)
		}
		if a[i].Query != b[i].Query {
			fmt.Fprintf(&sb, "; #%d query %q vs %q", i, a[i].Query, b[i].Query)
		}
		if a[i].Body != b[i].Body {
			fmt.Fprintf(&sb, "; #%d body %s vs %s", i, a[i].Body, b[i].Body)
		}
		if a[i].Header != b[i].Header {
			fmt.Fprintf(&sb, "; #%d headers %q vs %q", i, a[i].Header, b[i].Header)
		}
		if a[i].Status != b[i].Status {
			fmt.Fprintf(&sb, "; #%d status %d vs %d", i, a[i].Status, b[i].Status)
		}
	}
	return sb.String()
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

// ClassFor maps an HTTP status to the SDK-neutral outcome class the stubs use.
func ClassFor(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "ok"
	case status == 401:
		return "auth"
	case status == 403:
		return "forbidden"
	case status == 404:
		return "not_found"
	case status == 409:
		return "conflict"
	case status == 400 || status == 422:
		return "validation"
	}
	return "other"
}
