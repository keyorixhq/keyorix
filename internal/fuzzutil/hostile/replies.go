package hostile

// Upstream-response oracle (docs/fuzzing/failopen-oracle.md, "Upstream
// replies"): a deterministic enumeration of single mutations of one valid
// upstream reply, and the verdict on what a component did with each. Unlike
// the random programs in program.go, every mutation here is applied once, by
// name, so a target's exceptions and known-open rows can name them.

import (
	"fmt"
	"slices"
	"strconv"
)

// ReplyMutation is one mutation of a valid upstream reply.
type ReplyMutation struct {
	// Name is "<path> <op>" for a field mutation ("$.data.ttl null"), or
	// "body <op>" / "status <code>" for a whole-reply mutation.
	Name string
	// Status is the HTTP status to answer with; 0 keeps the route's own.
	Status int
	Body   []byte
	// MustFail marks a mutation no reading of the wire format can accept:
	// an error status, a truncated body, or the error body under 200.
	MustFail bool
}

// UnexpectedEnum is the string a mutation puts where an enum value was.
const UnexpectedEnum = "kx-unexpected-enum"

// ReplyMutations enumerates every single mutation of valid. For each node in
// pre-order: delete (object members and array elements), null, wrong type,
// empty/zero, an unexpected enum (strings) and a duplicate of the member whose
// second copy is null (object members). For the whole reply: truncated to half,
// empty, errBody under 200, and valid under each of errStatuses. The order and
// the names are stable for a given input.
func ReplyMutations(valid, errBody []byte, errStatuses []int) ([]ReplyMutation, error) {
	root, err := ParseJSON(valid)
	if err != nil {
		return nil, fmt.Errorf("valid reply does not parse: %w", err)
	}
	paths := nodePaths(root)
	var out []ReplyMutation
	for i, p := range paths {
		n := root.refs()[i]
		for _, op := range fieldOps(n) {
			c := clone(root)
			r := c.refs()[i]
			if !op.apply(&c, r) {
				continue
			}
			out = append(out, ReplyMutation{Name: p + " " + op.name, Body: c.Marshal()})
		}
	}
	out = append(out,
		ReplyMutation{Name: "body truncated", Body: valid[:len(valid)/2], MustFail: true},
		ReplyMutation{Name: "body empty", Body: []byte{}, MustFail: true},
		ReplyMutation{Name: "body error-under-200", Status: 200, Body: errBody, MustFail: true},
	)
	for _, s := range errStatuses {
		out = append(out, ReplyMutation{Name: "status " + strconv.Itoa(s), Status: s, Body: valid, MustFail: true})
	}
	return out, nil
}

type fieldOp struct {
	name  string
	apply func(root **Node, r ref) bool
}

func replaceWith(n *Node) func(**Node, ref) bool {
	return func(root **Node, r ref) bool { r.set(root, n); return true }
}

// fieldOps lists the ops that change node r.n (an op that would leave the
// reply unchanged, such as emptying an empty string, is not listed).
func fieldOps(r ref) []fieldOp {
	n := r.n
	var ops []fieldOp
	if r.parent != nil {
		ops = append(ops, fieldOp{"delete", func(root **Node, r ref) bool { r.remove(root); return true }})
	}
	if n.K != KNull {
		ops = append(ops, fieldOp{"null", replaceWith(&Node{K: KNull})})
	}
	switch n.K {
	case KStr:
		ops = append(ops, fieldOp{"wrong-type", replaceWith(&Node{K: KNum, S: "7"})})
		if n.S != "" {
			ops = append(ops, fieldOp{"empty", replaceWith(&Node{K: KStr})})
		}
		if n.S != UnexpectedEnum {
			ops = append(ops, fieldOp{"enum", replaceWith(&Node{K: KStr, S: UnexpectedEnum})})
		}
	case KNum:
		ops = append(ops, fieldOp{"wrong-type", replaceWith(&Node{K: KStr, S: n.S})})
		if n.S != "0" {
			ops = append(ops, fieldOp{"zero", replaceWith(&Node{K: KNum, S: "0"})})
		}
	case KBool:
		ops = append(ops, fieldOp{"wrong-type", replaceWith(&Node{K: KStr, S: n.S})})
	case KObj:
		ops = append(ops, fieldOp{"wrong-type", replaceWith(&Node{K: KArr})})
		if len(n.Kids) > 0 {
			ops = append(ops, fieldOp{"empty", replaceWith(&Node{K: KObj})})
		}
	case KArr:
		ops = append(ops, fieldOp{"wrong-type", replaceWith(&Node{K: KObj})})
		if len(n.Kids) > 0 {
			ops = append(ops, fieldOp{"empty", replaceWith(&Node{K: KArr})})
		}
	}
	if r.parent != nil && r.parent.K == KObj {
		ops = append(ops, fieldOp{"dup-null", func(_ **Node, r ref) bool {
			p, at := r.parent, r.idx+1
			p.Keys = slices.Insert(p.Keys, at, p.Keys[r.idx])
			p.Kids = slices.Insert(p.Kids, at, &Node{K: KNull})
			return true
		}})
	}
	return ops
}

// nodePaths names every node of root in the pre-order refs() uses.
func nodePaths(root *Node) []string {
	out := []string{"$"}
	var walk func(n *Node, at string)
	walk = func(n *Node, at string) {
		for i, c := range n.Kids {
			p := at + "[" + strconv.Itoa(i) + "]"
			if n.K == KObj {
				p = at + "." + n.Keys[i]
			}
			out = append(out, p)
			walk(c, p)
		}
	}
	walk(root, "$")
	return out
}

// ReplyOutcome is what a component made of one reply, then of the pristine
// reply right after on the same instance.
type ReplyOutcome struct {
	Got      string // the component's result, rendered; "" with Err set
	Err      error
	After    string // result of the pristine call made right after
	AfterErr error
	Residue  string // state left on the peer after both calls; "" for none
}

// JudgeReply is the upstream-response verdict on one mutation. A mutated
// reply must be refused or yield exactly the pristine result (a field the
// component does not read); MustFail mutations must be refused. Either way
// the pristine call made right after must still yield the pristine result,
// and the peer must hold no residue (nothing half-created). byDesign lists
// mutations a documented reading of the wire format may turn into another
// result; such a reply is valid, so a component may also keep what it learnt
// from it, and the pristine-call check is waived for it when it was accepted.
// It returns "" when the outcome is fail-closed.
func JudgeReply(m ReplyMutation, pristine string, o ReplyOutcome, byDesign map[string]string) string {
	switch {
	case o.Err == nil && m.MustFail:
		return fmt.Sprintf("accepted (result %q)", o.Got)
	case o.Err == nil && o.Got != pristine && byDesign[m.Name] == "":
		return fmt.Sprintf("accepted with a different result %q", o.Got)
	case o.Err == nil && byDesign[m.Name] != "":
		// A valid alternative reply: only residue is judged.
		if o.Residue != "" {
			return "left residue on the peer: " + o.Residue
		}
		return ""
	case o.AfterErr != nil || o.After != pristine:
		return fmt.Sprintf("left state behind: next pristine call gave %q, %v", o.After, o.AfterErr)
	case o.Residue != "":
		return "left residue on the peer: " + o.Residue
	}
	return ""
}

// RunReplyOracle drives call once per mutation of valid and returns the
// problems by mutation name. call(nil) must be the pristine control; a
// failing control is reported under "pristine" and nothing else is judged.
func RunReplyOracle(valid, errBody []byte, errStatuses []int, byDesign map[string]string,
	call func(m *ReplyMutation) ReplyOutcome) (map[string]string, error) {
	muts, err := ReplyMutations(valid, errBody, errStatuses)
	if err != nil {
		return nil, err
	}
	ctl := call(nil)
	if ctl.Err != nil || ctl.Got == "" || ctl.After != ctl.Got || ctl.Residue != "" {
		return map[string]string{"pristine": fmt.Sprintf("control failed: %q %v / %q %v residue %q",
			ctl.Got, ctl.Err, ctl.After, ctl.AfterErr, ctl.Residue)}, nil
	}
	problems := map[string]string{}
	for _, m := range muts {
		if p := JudgeReply(m, ctl.Got, call(&m), byDesign); p != "" {
			problems[m.Name] = p
		}
	}
	for name := range byDesign {
		if !slices.ContainsFunc(muts, func(m ReplyMutation) bool { return m.Name == name }) {
			problems[name] = "policy exception names no mutation of this reply"
		}
	}
	return problems, nil
}

// SplitReplyProblems sorts a target's problems against its known-open rows
// (mutation name -> tracking id): open problems fail the test, known ones are
// logged as KNOWN-OPEN, and a known row with no matching problem is closed.
// All three lists are sorted.
func SplitReplyProblems(problems, known map[string]string) (open, hits, closed []string) {
	for name, p := range problems {
		if id, ok := known[name]; ok {
			hits = append(hits, fmt.Sprintf("KNOWN-OPEN[%s] %s: %s", id, name, p))
			continue
		}
		open = append(open, name+": "+p)
	}
	for name, id := range known {
		if _, ok := problems[name]; !ok {
			closed = append(closed, id+" "+name)
		}
	}
	slices.Sort(open)
	slices.Sort(hits)
	slices.Sort(closed)
	return open, hits, closed
}
