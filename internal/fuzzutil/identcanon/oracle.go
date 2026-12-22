package identcanon

import "fmt"

// Outcome is what a create did with a name.
type Outcome int

const (
	// Created: a new object now exists under the name.
	Created Outcome = iota
	// Duplicate: refused because an existing object holds an equal name.
	Duplicate
	// Rejected: refused by validation (charset, length, whitespace, ...).
	Rejected
	// Failed: any other error; not evidence either way.
	Failed
)

func (o Outcome) String() string {
	return [...]string{"created", "duplicate", "rejected", "failed"}[o]
}

// Found is the result of a lookup by name.
type Found struct {
	OK    bool
	ID    uint
	Label string // the name the found object was created with
}

// Allow is the result of an operation addressed by name, made by a principal
// that holds no grant anywhere (so every operation on any object must be
// denied).
type Allow struct {
	Applicable bool // the kind has such an operation
	Allowed    bool
	Resolved   uint // object the operation acted on (0 = none)
}

// Adapter binds the oracle to one identifier kind in one world. Create must
// make Label the name it was given.
type Adapter interface {
	Kind() string
	MaxLen() int
	Create(name string) (id uint, out Outcome, err error)
	Lookup(name string) (Found, error)
	// Denied runs an operation addressed by name as the grantless principal.
	Denied(name string) (Allow, error)
}

// Violation classes.
const (
	SplitIdentity = "SPLIT-IDENTITY"
	PolicyShadow  = "POLICY-SHADOW"
	CrossedObject = "CROSSED-OBJECT"
)

// Violation is one oracle report.
type Violation struct {
	Class  string
	Kind   string
	VClass string // variant class
	X, Y   string
	Detail string
	// YOutcome is what the create of Y did, so a tolerance can name the direction
	// of a split (Duplicate: uniqueness folds, lookup misses; Created: lookup
	// answers another object).
	YOutcome Outcome
}

func (v Violation) String() string {
	return fmt.Sprintf("%s kind=%s variant=%s X=%q Y=%q: %s", v.Class, v.Kind, v.VClass, v.X, v.Y, v.Detail)
}

// Obs is everything observed for one (X, Y) pair, in order: X created, Y looked
// up and operated on, Y created, then lookups of both again.
type Obs struct {
	Kind, VClass, X, Y string
	XID                uint
	YBefore            Found // lookup(Y) while only X exists
	DeniedY            Allow // operation addressed by Y, before Y is created
	YOutcome           Outcome
	YID                uint
	XAfter, YAfter     Found // lookups after the create of Y
}

// Violations decides one observation. Pure: no I/O, so planted observations
// can show each rule fires.
//
// It does not verify: that a name the kind rejects is rejected for a good
// reason; that Y's rejection is itself consistent across transports; any
// authorisation decision other than "a grantless principal is refused" (it
// cannot see an over-grant to a principal that does hold grants); object
// creation orders other than X-then-Y.
func Violations(o Obs) []Violation {
	var out []Violation
	add := func(class, detail string) {
		out = append(out, Violation{class, o.Kind, o.VClass, o.X, o.Y, detail, o.YOutcome})
	}
	// Y may legitimately collide with an object other than X (a raw spelling a
	// shared world already holds), so the rule is about lookup versus uniqueness,
	// not about X in particular.
	switch o.YOutcome {
	case Created:
		if o.YBefore.OK {
			add(SplitIdentity, fmt.Sprintf("uniqueness treats Y as new but lookup of Y finds object %d (X is %d)", o.YBefore.ID, o.XID))
		}
	case Duplicate:
		if !o.YBefore.OK {
			add(SplitIdentity, "uniqueness treats Y as equal to an existing name but lookup of Y finds nothing")
		}
	}
	if o.DeniedY.Applicable && o.DeniedY.Allowed && o.DeniedY.Resolved == o.XID {
		add(PolicyShadow, "operation addressed by Y acted on X and was allowed for a principal with no grant")
	}
	if o.YOutcome == Created && o.YID != o.XID {
		if o.YAfter.OK && o.YAfter.ID != o.YID {
			add(CrossedObject, fmt.Sprintf("after both exist, lookup of Y returns object %d, not Y's own %d", o.YAfter.ID, o.YID))
		}
		if o.XAfter.OK && o.XAfter.ID != o.XID {
			add(CrossedObject, fmt.Sprintf("after both exist, lookup of X returns object %d, not X's own %d", o.XAfter.ID, o.XID))
		}
		if !o.YAfter.OK {
			add(CrossedObject, "Y was created but a lookup of Y no longer finds it")
		}
	}
	return out
}

// Check runs the oracle for one pair on a live adapter. X is created first; a
// refused X is not a violation (ok=false) because there is nothing to compare.
// The caller must pass a base unique to this call in the adapter's world so a
// variant of an earlier base cannot collide with this one.
func Check(a Adapter, x string, v Variant) (viol []Violation, ok bool, err error) {
	xid, out, err := a.Create(x)
	if err != nil || out != Created {
		return nil, false, err
	}
	o := Obs{Kind: a.Kind(), VClass: v.Class, X: x, Y: v.Value, XID: xid}
	if o.YBefore, err = a.Lookup(v.Value); err != nil {
		return nil, false, err
	}
	if o.DeniedY, err = a.Denied(v.Value); err != nil {
		return nil, false, err
	}
	o.YID, o.YOutcome, err = a.Create(v.Value)
	if err != nil || o.YOutcome == Failed {
		return nil, false, err
	}
	if o.XAfter, err = a.Lookup(x); err != nil {
		return nil, false, err
	}
	if o.YAfter, err = a.Lookup(v.Value); err != nil {
		return nil, false, err
	}
	return Violations(o), true, nil
}
