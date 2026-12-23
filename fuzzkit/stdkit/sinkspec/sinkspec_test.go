// Code generated from internal/fuzzutil/sinkspec/sinkspec_test.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

package sinkspec

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// a spec of every rule kind; Real is a stand-in validator that the test calls.
func fullSpec() Spec {
	return Spec{
		Sink:             "test",
		MaxNameLen:       8,
		RequireValidUTF8: true,
		Forbidden:        func(r rune) bool { return r == 0x2028 || r == 0x2029 },
		Enums:            map[string][]string{"kind": {"a", "b"}},
		KnownKey:         func(k string) bool { return k == "known" },
		Real: func(in Input) error {
			if in.Name == "real-bad" {
				return errors.New("no")
			}
			return nil
		},
	}
}

// each case is invalid for exactly one rule; rule is the expected Violation.Rule.
func invalidShapes() map[string]Input {
	return map[string]Input{
		"name-too-long":       {Name: strings.Repeat("x", 9)},
		"invalid-utf8":        {Name: "a\xffb"},
		"forbidden-codepoint": {Name: "a b"},
		"enum":                {Enums: map[string]string{"kind": "zzz"}},
		"unknown-key":         {Keys: []string{"other"}},
		"real-validator":      {Name: "real-bad"},
	}
}

func TestEveryRuleFiresOnItsShape(t *testing.T) {
	s := fullSpec()
	for rule, in := range invalidShapes() {
		v := s.Violates(in)
		found := false
		for _, x := range v {
			found = found || x.Rule == rule
		}
		if !found {
			t.Errorf("rule %s did not fire: %v", rule, v)
		}
	}
	valid := Input{Name: "ok", Keys: []string{"known"}, Enums: map[string]string{"kind": "a"}}
	if v := s.Violates(valid); len(v) != 0 {
		t.Fatalf("valid input flagged: %v", v)
	}
	// boundary: exactly the cap is valid
	if v := s.Violates(Input{Name: strings.Repeat("x", 8)}); len(v) != 0 {
		t.Fatalf("name at the cap flagged: %v", v)
	}
}

// Safety direction 1 (red/green): an invalid input that the sink rejects is the ONLY excused case.
func TestInvalidInputRejectedIsExcused(t *testing.T) {
	s := fullSpec()
	for rule, in := range invalidShapes() {
		o, v := s.Classify(in, true)
		if o != ExpectedRejection || o.IsFinding() || len(v) == 0 {
			t.Errorf("%s: rejected invalid input not excused: %v", rule, o)
		}
	}
}

// Safety direction 2 (red/green): an invalid input the sink ACCEPTED is never excused.
func TestInvalidInputAcceptedIsStillAFinding(t *testing.T) {
	s := fullSpec()
	for rule, in := range invalidShapes() {
		o, _ := s.Classify(in, false)
		if o != FindingInvalidAccepted || !o.IsFinding() {
			t.Errorf("%s: accepted invalid input excused: %v", rule, o)
		}
	}
}

// Safety direction 3: a valid input the sink REJECTED is never excused.
func TestValidInputRejectedIsStillAFinding(t *testing.T) {
	s := fullSpec()
	valid := Input{Name: "ok", Keys: []string{"known"}, Enums: map[string]string{"kind": "b"}}
	if o, _ := s.Classify(valid, true); o != FindingValidRejected || !o.IsFinding() {
		t.Fatalf("rejected valid input excused: %v", o)
	}
	if o, _ := s.Classify(valid, false); o != OK {
		t.Fatalf("valid accepted: %v", o)
	}
}

// The excuse must follow the DECLARED spec: weaken the declaration and the same
// rejection becomes a finding again (proves the excuse is driven by the spec, not constant).
func TestExcuseDependsOnTheDeclaration(t *testing.T) {
	long := Input{Name: strings.Repeat("x", 300)}
	if o, _ := (Spec{MaxNameLen: 255}).Classify(long, true); o != ExpectedRejection {
		t.Fatalf("cap 255: %v", o)
	}
	if o, _ := (Spec{MaxNameLen: 1000}).Classify(long, true); o != FindingValidRejected {
		t.Fatalf("cap 1000 must not excuse: %v", o)
	}
	if o, _ := (Spec{}).Classify(long, true); o != FindingValidRejected {
		t.Fatalf("empty spec must not excuse anything: %v", o)
	}
}

// A spec cannot be built from the product's error text: Classify and Violates take
// no string/error parameter beyond the structured Input, and Spec has no field that
// holds a message. This pins the signature so a later "excuse if the error says X"
// parameter turns the test red.
func TestClassifyHasNoErrorTextParameter(t *testing.T) {
	m, _ := reflect.TypeFor[Spec]().MethodByName("Classify")
	if m.Type.NumIn() != 3 || m.Type.In(1) != reflect.TypeFor[Input]() || m.Type.In(2) != reflect.TypeFor[bool]() {
		t.Fatalf("Classify signature changed: %v", m.Type)
	}
	errT := reflect.TypeFor[error]()
	for f := range reflect.TypeFor[Spec]().Fields() {
		if f.Type.Kind() == reflect.Func {
			// the only functions are predicates and the Real validator; none may take an error or return a spec
			for in := range f.Type.Ins() {
				if in.Implements(errT) {
					t.Errorf("Spec.%s takes an error", f.Name)
				}
			}
		}
	}
}

// Violation text never carries the input bytes.
func TestWhyNeverEchoesInput(t *testing.T) {
	s := fullSpec()
	secret := "SECRETSHAPE "
	v := s.Violates(Input{Name: secret, Keys: []string{secret}})
	if len(v) == 0 {
		t.Fatal("premise: want violations")
	}
	if strings.Contains(Summary(v), "SECRETSHAPE") {
		t.Fatalf("Why echoes input: %s", Summary(v))
	}
}

// Real is called, not copied: a spec with only Real follows the validator's verdict.
func TestRealValidatorIsCalled(t *testing.T) {
	calls := 0
	s := Spec{Real: func(Input) error { calls++; return errors.New("x") }}
	if o, _ := s.Classify(Input{Name: "n"}, true); o != ExpectedRejection || calls != 1 {
		t.Fatalf("outcome %v calls %d", o, calls)
	}
}
