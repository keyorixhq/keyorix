// Code generated from internal/fuzzutil/sinkspec/sinkspec.go by TestStdkitMirror (internal/fuzzutil/stdkit_mirror_test.go); DO NOT EDIT.
// Edit the source and run: go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
// SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending

// Package sinkspec lets a fuzz oracle say what input a sink can legitimately
// accept, so a rejection of input the sink is DEFINED to reject (a name over the
// length cap, invalid UTF-8 into a Postgres text column, an unknown config key, a
// value outside an enum) is classified as an expected rejection instead of a
// product finding.
//
// Safety rule (the reason this package exists in this shape): the spec only
// EXCUSES a rejection of an input that violates the declared spec. Every other
// combination stays a finding:
//
//	input valid for the sink,   accepted -> OK
//	input valid for the sink,   rejected -> FindingValidRejected   (never excused)
//	input invalid for the sink, rejected -> ExpectedRejection      (the only excuse)
//	input invalid for the sink, accepted -> FindingInvalidAccepted (never excused)
//
// A spec is declared from constants or from the validator the product itself
// uses (Spec.Real, which is CALLED, not copied). Classify takes only a bool
// "rejected": it has no parameter that could carry the product's error text, so a
// harness cannot derive the spec from the very message it is trying to excuse
// (TestClassifyHasNoErrorTextParameter pins that signature).
//
// What this does NOT verify: that the sink rejected for the REASON the spec names
// (an invalid input rejected for an unrelated reason is excused too, because the
// verdict is by input, not by message); that the spec is complete (a rule
// missing from the declaration makes an invalid input look valid, so its
// rejection stays a finding: the failure is loud, not silent); or anything about
// what the sink does with a valid input beyond accept/reject.
package sinkspec

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Input is what a harness feeds the sink, described by the facts the spec can
// judge. A zero field is "not part of this input".
type Input struct {
	// Name is a key / resource name (length, UTF-8 and code points are checked).
	Name string
	// Keys are mapping keys the document carries; each is checked against Spec.KnownKey.
	Keys []string
	// Enums maps a field path to the value the input puts in it.
	Enums map[string]string
}

// Spec declares what the sink accepts. Fields left zero declare nothing.
type Spec struct {
	// Sink names the sink, for reports.
	Sink string
	// MaxNameLen is the byte cap on Input.Name (0: no cap declared).
	MaxNameLen int
	// RequireValidUTF8 makes Input.Name and Input.Keys with invalid UTF-8 a violation.
	RequireValidUTF8 bool
	// Forbidden reports a code point the sink refuses in a name or key (nil: none).
	Forbidden func(r rune) bool
	// Enums maps a field path to its permitted values. A value for a declared
	// path outside the list is a violation; an undeclared path is not judged.
	Enums map[string][]string
	// KnownKey reports whether the sink recognises a key (nil: keys are not judged).
	KnownKey func(key string) bool
	// Real is the product's own validator, called on the input; a non-nil error
	// is a violation. Prefer it to copying rules into the fields above.
	Real func(Input) error
}

// Violation is one rule of the spec an input breaks.
type Violation struct {
	Rule string // short stable id: name-too-long, invalid-utf8, forbidden-codepoint, enum, unknown-key, real-validator
	Why  string // human sentence; never contains the offending bytes
}

// Violates returns every spec rule in breaks, empty when the input is valid for
// the sink. Why strings describe the shape (lengths, positions, a rune's
// number), never the input's bytes.
func (s Spec) Violates(in Input) []Violation {
	var v []Violation
	if s.MaxNameLen > 0 && len(in.Name) > s.MaxNameLen {
		v = append(v, Violation{"name-too-long", fmt.Sprintf("name is %d bytes, sink %s caps at %d", len(in.Name), s.Sink, s.MaxNameLen)})
	}
	texts := append([]string{in.Name}, in.Keys...)
	if s.RequireValidUTF8 {
		for i, t := range texts {
			if !utf8.ValidString(t) {
				v = append(v, Violation{"invalid-utf8", fmt.Sprintf("text %d is not valid UTF-8, sink %s requires it", i, s.Sink)})
				break
			}
		}
	}
	if s.Forbidden != nil {
	outer:
		for i, t := range texts {
			for j := 0; j < len(t); {
				r, w := utf8.DecodeRuneInString(t[j:])
				j += w
				if r == utf8.RuneError && w == 1 {
					continue // invalid byte: the invalid-utf8 rule's business, not a code point
				}
				if s.Forbidden(r) {
					v = append(v, Violation{"forbidden-codepoint", fmt.Sprintf("text %d holds U+%04X, which sink %s refuses", i, r, s.Sink)})
					break outer
				}
			}
		}
	}
	for path, val := range in.Enums {
		allowed, declared := s.Enums[path]
		if !declared {
			continue
		}
		if !slices.Contains(allowed, val) {
			v = append(v, Violation{"enum", fmt.Sprintf("field %s holds a value outside its %d permitted values", path, len(allowed))})
		}
	}
	if s.KnownKey != nil {
		for i, k := range in.Keys {
			if !s.KnownKey(k) {
				v = append(v, Violation{"unknown-key", fmt.Sprintf("key %d is not a key sink %s recognises", i, s.Sink)})
			}
		}
	}
	if s.Real != nil {
		if err := s.Real(in); err != nil {
			v = append(v, Violation{"real-validator", "the product's own validator refuses this input"})
		}
	}
	return v
}

// Outcome is the oracle-facing verdict.
type Outcome int

const (
	// OK: valid input, accepted.
	OK Outcome = iota
	// ExpectedRejection: input invalid for the sink, rejected. Not a finding.
	ExpectedRejection
	// FindingValidRejected: input valid for the sink, rejected. Still a finding.
	FindingValidRejected
	// FindingInvalidAccepted: input invalid for the sink, accepted. Still a finding.
	FindingInvalidAccepted
)

func (o Outcome) String() string {
	switch o {
	case OK:
		return "ok"
	case ExpectedRejection:
		return "input invalid for sink: expected rejection, not a finding"
	case FindingValidRejected:
		return "valid input rejected: finding"
	case FindingInvalidAccepted:
		return "invalid input accepted: finding"
	}
	return "unknown"
}

// IsFinding reports whether the oracle must still raise this outcome.
func (o Outcome) IsFinding() bool { return o == FindingValidRejected || o == FindingInvalidAccepted }

// Classify judges one sink call: rejected is whether the sink refused the input.
// It takes no error value or message on purpose (see the package comment).
func (s Spec) Classify(in Input, rejected bool) (Outcome, []Violation) {
	v := s.Violates(in)
	switch {
	case len(v) == 0 && !rejected:
		return OK, nil
	case len(v) == 0 && rejected:
		return FindingValidRejected, nil
	case rejected:
		return ExpectedRejection, v
	default:
		return FindingInvalidAccepted, v
	}
}

// Summary renders violations for a report line.
func Summary(v []Violation) string {
	parts := make([]string, len(v))
	for i, x := range v {
		parts[i] = x.Rule + ": " + x.Why
	}
	return strings.Join(parts, "; ")
}
