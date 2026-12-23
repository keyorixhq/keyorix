package sdkdiff

import (
	"fmt"
	"strings"
)

// Step is one operation of a sequence. Op is an OpenAPI operationId. Ref is
// the symbolic handle of the object the step creates or acts on ("s1" secret,
// "t1" token, "m1" member); legs map it to the id the server assigned.
type Step struct {
	Op   string
	Ref  string
	Args map[string]any
}

// Sequence is a generated flow.
type Sequence struct {
	Flow  string
	Scope Scope
	Steps []Step
}

// Scope names the seeded project and environment every flow runs in.
type Scope struct {
	Project string
	Env     string
}

// Params are the fuzzable knobs of a sequence. Every field indexes a pool or
// toggles a step, so any byte string maps to a valid sequence.
type Params struct {
	Flow    int // 0 secret lifecycle, 1 token lifecycle, 2 membership
	Scope   int
	Name    int
	Value   int
	Value2  int
	Desc    int
	Updates int // extra versions written with updateSecret
	Rotate  bool
	Rollbk  bool
	Delete  bool
	Restore bool
	Reread  bool // read once more after delete (expect refusal)
	Role    int
}

// Value pools. Edge shapes the SDK serialisers could treat differently:
// empty, NUL-free control characters, quoting, multi-byte, long, boundary
// lengths (the OpenAPI document caps name at 255 and description at 1024).
var (
	NamePool = []string{
		"alpha-1", "with space", "ünï-çödé", "a/b", "dots.and-dashes", "%41",
		"a?b=c", strings.Repeat("n", 255), strings.Repeat("n", 256), "",
		" lead", "CAPS", "日本語", "emoji-🔑", "../up", "semi;colon",
	}
	ValuePool = []string{
		"v1", "", "multi\nline", "q\"uote\\back", "ünï-çödé-value",
		strings.Repeat("x", 4096), "  spaced  ", "null", "0", "true",
		"{\"json\":\"value\"}", "tab\tsep", "</script>&amp;", "日本語値",
	}
	DescPool = []string{
		"", "note", "ünï-çödé note", strings.Repeat("d", 1024), strings.Repeat("d", 1025),
		" ", "multi\nline note",
	}
	// project_viewer and project_admin are seeded project roles the server
	// grants; the last two are refused (400) and keep the refusal path covered.
	RolePool   = []string{"project_viewer", "project_admin", "nonexistent-role", ""}
	ScopePool  = []Scope{{"proja", "prod"}, {"projb", "prod"}}
	FlowNames  = []string{"secret-lifecycle", "token-lifecycle", "membership"}
	flowsCount = len(FlowNames)
)

func pick[T any](pool []T, i int) T {
	if i < 0 {
		i = -i
	}
	return pool[i%len(pool)]
}

// FromBytes maps arbitrary bytes onto Params (fuzz entry point). Short input
// is zero-padded, so the empty input is the first pool entry of everything.
func FromBytes(b []byte) Params {
	g := func(i int) int {
		if i < len(b) {
			return int(b[i])
		}
		return 0
	}
	f := func(i int) bool { return g(i)&1 == 1 }
	return Params{
		Flow: g(0) % flowsCount, Scope: g(1), Name: g(2), Value: g(3), Value2: g(4),
		Desc: g(5), Updates: g(6) % 3, Rotate: f(7), Rollbk: f(8), Delete: f(9),
		Restore: f(10), Reread: f(11), Role: g(12),
	}
}

// Generate builds the sequence for p and checks every step against the
// OpenAPI document: the operationId must exist, and request-body fields must
// be documented properties with the required ones present.
func Generate(spec *Spec, p Params) (Sequence, error) {
	sc := pick(ScopePool, p.Scope)
	seq := Sequence{Flow: FlowNames[abs(p.Flow)%flowsCount], Scope: sc}
	switch seq.Flow {
	case "secret-lifecycle":
		seq.Steps = secretFlow(p)
	case "token-lifecycle":
		seq.Steps = tokenFlow(p)
	case "membership":
		seq.Steps = memberFlow(p)
	}
	for _, st := range seq.Steps {
		op, err := spec.Require(st.Op)
		if err != nil {
			return Sequence{}, err
		}
		if body, ok := st.Args["body"].(map[string]any); ok {
			if err := op.CheckBody(body); err != nil {
				return Sequence{}, err
			}
		}
	}
	return seq, nil
}

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

func secretFlow(p Params) []Step {
	name, val, desc := pick(NamePool, p.Name), pick(ValuePool, p.Value), pick(DescPool, p.Desc)
	// "$env" and "$project" are bound to the scope's ids by the leg that runs the step
	create := map[string]any{"name": name, "value": val, "type": "generic", "environment_id": "$env", "project_id": "$project"}
	if desc != "" {
		create["description"] = desc
	}
	steps := []Step{{Op: "createSecret", Ref: "s1", Args: map[string]any{"body": create}}}
	for i := 0; i < p.Updates; i++ {
		steps = append(steps, Step{Op: "updateSecret", Ref: "s1", Args: map[string]any{"body": map[string]any{"value": fmt.Sprintf("%s#u%d", pick(ValuePool, p.Value2+i), i)}}})
	}
	steps = append(steps, Step{Op: "getSecret", Ref: "s1", Args: map[string]any{"include_value": true}})
	if p.Rotate {
		steps = append(steps,
			Step{Op: "rotateSecret", Ref: "s1", Args: map[string]any{"body": map[string]any{"new_value": pick(ValuePool, p.Value2) + "#rot"}}},
			Step{Op: "getSecret", Ref: "s1", Args: map[string]any{"include_value": true}})
	}
	if p.Rollbk {
		steps = append(steps, Step{Op: "rollbackSecret", Ref: "s1", Args: map[string]any{"body": map[string]any{"version": 1}}})
	}
	if p.Delete {
		steps = append(steps, Step{Op: "deleteSecret", Ref: "s1"})
		if p.Reread {
			steps = append(steps, Step{Op: "getSecret", Ref: "s1", Args: map[string]any{"include_value": true}})
		}
		if p.Restore {
			steps = append(steps,
				Step{Op: "restoreSecret", Ref: "s1"},
				Step{Op: "getSecret", Ref: "s1", Args: map[string]any{"include_value": true}})
		}
	}
	return steps
}

func tokenFlow(p Params) []Step {
	create := map[string]any{"name": pick(NamePool, p.Name)}
	if p.Rotate {
		create["scopes"] = []any{"secrets.read"}
	}
	steps := []Step{
		{Op: "createPAT", Ref: "t1", Args: map[string]any{"body": create}},
		{Op: "listSecrets", Ref: "t1", Args: map[string]any{"as_token": true}},
	}
	if !p.Delete {
		return steps
	}
	steps = append(steps,
		Step{Op: "revokePAT", Ref: "t1"},
		Step{Op: "listSecrets", Ref: "t1", Args: map[string]any{"as_token": true}})
	if p.Reread {
		steps = append(steps, Step{Op: "revokePAT", Ref: "t1"})
	}
	return steps
}

func memberFlow(p Params) []Step {
	steps := []Step{
		{Op: "addProjectMember", Ref: "m1", Args: map[string]any{"body": map[string]any{"user_id": "$member", "role": pick(RolePool, p.Role)}}},
		{Op: "listProjectMembers", Ref: "m1"},
	}
	if p.Rotate {
		steps = append(steps, Step{Op: "addProjectMember", Ref: "m1", Args: map[string]any{"body": map[string]any{"user_id": "$member", "role": pick(RolePool, p.Role)}}})
	}
	if p.Delete {
		steps = append(steps, Step{Op: "removeProjectMember", Ref: "m1"})
		if p.Reread {
			steps = append(steps, Step{Op: "removeProjectMember", Ref: "m1"})
		}
	}
	return steps
}
