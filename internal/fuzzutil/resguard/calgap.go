package resguard

// calgap.go: the hostile-seed-class half of the calibration-gap check
// (scripts/fuzzing/calgap is the coverage half). Coverage cannot show these
// classes: a branch reached with a SMALL length reads as covered although the
// cost it has when the length is large was never measured. So each budgeted
// target must declare, per class, which calibration seed belongs to it (a Match
// predicate over the seed bytes) or why the class does not apply to the protocol.
//
// What this does NOT verify: that Match is right about the seed (it is the
// target author's predicate, reviewed like any test); that the seed's measured
// cost is representative; or that the class list is exhaustive for a protocol.
// It checks only that every class has a matching seed or a stated reason.
//
// Report-only by default: a missing class is logged as a CALGAP-CLASS line and
// never fails. RESGUARD_CALGAP_ENFORCE=1 makes it fail. The flip from report-only
// to enforcing is a human decision (documented in README.md, not automatic and
// not date-driven: INV guard-rollout-contract forbids calendar reads in tests).

import (
	"fmt"
	"os"
	"strings"
)

// HostileClass names a seed class independent of branch coverage.
type HostileClass string

const (
	// ClassLenAtMax: a length or count prefix at its maximum representable or
	// product-allowed value.
	ClassLenAtMax HostileClass = "len-at-max"
	// ClassLenOverCap: a length prefix just over the product's own cap.
	ClassLenOverCap HostileClass = "len-over-cap"
	// ClassNested: nested structure to the parser's depth limit.
	ClassNested HostileClass = "nested-to-depth"
	// ClassRepeated: many repeated small units.
	ClassRepeated HostileClass = "repeated-small-units"
	// ClassEmpty: an empty message.
	ClassEmpty HostileClass = "empty-message"
)

// HostileClasses is the full list a target must cover or exempt.
var HostileClasses = []HostileClass{ClassLenAtMax, ClassLenOverCap, ClassNested, ClassRepeated, ClassEmpty}

// ClassDecl is one target's answer for one class: either Match (a predicate that
// is true for at least one calibration-corpus seed) or NotApplicable with a reason.
type ClassDecl struct {
	Class         HostileClass
	Match         func(seed []byte) bool
	NotApplicable string // reason; non-empty exempts the class
}

// MissingClasses returns one line per class that has neither a matching seed in
// corpus nor a stated NotApplicable reason, and for a class declared with no
// Match and no reason. A class absent from decls is missing.
func MissingClasses(corpus [][]byte, decls []ClassDecl) []string {
	by := map[HostileClass]ClassDecl{}
	for _, d := range decls {
		by[d.Class] = d
	}
	var out []string
	for _, c := range HostileClasses {
		d, ok := by[c]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%s: not declared", c))
		case strings.TrimSpace(d.NotApplicable) != "":
			// exempt with a reason
		case d.Match == nil:
			out = append(out, fmt.Sprintf("%s: no predicate and no NotApplicable reason", c))
		default:
			hit := false
			for _, s := range corpus {
				if d.Match(s) {
					hit = true
					break
				}
			}
			if !hit {
				out = append(out, fmt.Sprintf("%s: no calibration seed matches", c))
			}
		}
	}
	return out
}

// CheckHostileClasses logs `CALGAP-CLASS <target> <missing line>` for each class the
// calibration corpus lacks, through logf, and fails through fatalf only when
// RESGUARD_CALGAP_ENFORCE=1. verified is an optional second set of seeds that are
// measured against the finished budget but are not part of the calibration (the
// claimed-size seeds of the pgx targets): a class only they reach is logged as
// `CALGAP-CLASS-VERIFIED` (calibration lacks it, the ceiling is still checked
// against it) and does not fail even when enforcing. Returns the missing lines.
func CheckHostileClasses(logf, fatalf func(string, ...any), target string, corpus, verified [][]byte, decls []ClassDecl) []string {
	miss := MissingClasses(corpus, decls)
	var hard []string
	for _, m := range miss {
		cls, _, _ := strings.Cut(m, ":")
		var one []ClassDecl
		for _, d := range decls {
			if string(d.Class) == cls {
				one = append(one, d)
			}
		}
		// MissingClasses over one decl reports the other four as undeclared; keep ours.
		if len(one) == 1 && one[0].Match != nil && !slicesContain(MissingClasses(verified, one), cls+": no calibration seed matches") {
			logf("CALGAP-CLASS-VERIFIED %s %s (reached only by seeds verified against the budget, not by calibration)", target, m)
			continue
		}
		hard = append(hard, m)
		logf("CALGAP-CLASS %s %s", target, m)
	}
	if len(hard) > 0 && os.Getenv("RESGUARD_CALGAP_ENFORCE") == "1" {
		fatalf("calibration corpus of %s misses hostile class(es): %s", target, strings.Join(hard, "; "))
	}
	return miss
}

func slicesContain(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
