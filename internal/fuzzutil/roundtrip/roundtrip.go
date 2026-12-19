// Package roundtrip is the shared oracle for codecs and normalisation
// functions: parse/serialise pairs must invert each other, a canonical form
// must be a fixed point, and the functions that decide "are these two names the
// same" must give one answer.
//
// Every check returns an error describing the first violated law instead of
// failing a testing.T, so a harness picks its own reporting (t.Fatal, a
// fuzz target, knownOpen filtering) and the helpers are themselves unit
// testable against planted defects.
package roundtrip

import (
	"errors"
	"fmt"
)

// Codec is a parse/serialise pair over a value type T whose text form is a
// string. Parse reports ok=false for text the codec rejects; a rejection is
// never a violation by itself.
type Codec[T any] struct {
	Name      string
	Parse     func(s string) (T, bool)
	Serialise func(x T) string
	Equal     func(a, b T) bool
}

// CheckValue checks the value-side law for a value x the serialiser is
// defined on: Parse(Serialise(x)) succeeds and equals x.
func (c Codec[T]) CheckValue(x T) error {
	s := c.Serialise(x)
	y, ok := c.Parse(s)
	if !ok {
		return fmt.Errorf("%s: value law: parse rejects its own serialisation %q", c.Name, s)
	}
	if !c.Equal(x, y) {
		return fmt.Errorf("%s: value law: parse(serialise(x)) != x; text %q, x=%+v, got=%+v", c.Name, s, x, y)
	}
	return nil
}

// CheckText checks the two text-side laws for any input s. Text the codec
// rejects is skipped (nil). For accepted text:
//
//	fixed point: Parse(Serialise(Parse(s))) succeeds and equals Parse(s)
//	stable:      Serialise(Parse(Serialise(Parse(s)))) == Serialise(Parse(s))
//
// The second law is the canonical form staying put on a second pass; it is
// separate from the first because a codec can keep the value and still drift
// in spelling.
func (c Codec[T]) CheckText(s string) error {
	x, ok := c.Parse(s)
	if !ok {
		return nil
	}
	s1 := c.Serialise(x)
	y, ok := c.Parse(s1)
	if !ok {
		return fmt.Errorf("%s: fixed point: parse accepts %q but rejects its canonical form %q", c.Name, s, s1)
	}
	if !c.Equal(x, y) {
		return fmt.Errorf("%s: fixed point: value changed on re-parse of canonical form %q (input %q); first=%+v second=%+v", c.Name, s1, s, x, y)
	}
	if s2 := c.Serialise(y); s2 != s1 {
		return fmt.Errorf("%s: canonical form unstable: %q then %q (input %q)", c.Name, s1, s2, s)
	}
	return nil
}

// Idempotent reports whether f(f(x)) equals f(x). eq compares two results.
func Idempotent[T any](name string, f func(T) T, eq func(a, b T) bool, x T) error {
	once := f(x)
	twice := f(once)
	if !eq(once, twice) {
		return fmt.Errorf("%s: not idempotent on %+v: f(x)=%+v f(f(x))=%+v", name, x, once, twice)
	}
	return nil
}

// IdempotentString is Idempotent for string normalisers.
func IdempotentString(name string, f func(string) string, s string) error {
	return Idempotent(name, f, func(a, b string) bool { return a == b }, s)
}

// Relation is one function's answer to "are a and b the same".
type Relation struct {
	Name string
	Same func(a, b string) bool
}

// KeyRelation turns a key function (a fold, a canonical form) into a
// Relation: a and b are the same when their keys are equal.
func KeyRelation(name string, key func(string) string) Relation {
	return Relation{Name: name, Same: func(a, b string) bool { return key(a) == key(b) }}
}

// EquivalenceAgrees checks that every relation gives the same answer for the
// pair (a, b). It is the oracle for code paths that must define one equality:
// the uniqueness check, the lookup, the search, the authorisation match.
// A relation that cannot answer (the pair is outside its domain) should be
// left out of the call by the harness, not answered false.
func EquivalenceAgrees(a, b string, rels ...Relation) error {
	if len(rels) < 2 {
		return errors.New("EquivalenceAgrees needs at least two relations")
	}
	first := rels[0].Same(a, b)
	for _, r := range rels[1:] {
		if got := r.Same(a, b); got != first {
			return fmt.Errorf("equivalence disagreement on (%q, %q): %s=%v but %s=%v",
				a, b, rels[0].Name, first, r.Name, got)
		}
	}
	return nil
}
