package resguard

import (
	"strings"
	"testing"
)

func fixtureDecls(emptyMatch bool) []ClassDecl {
	big := func(s []byte) bool { return len(s) >= 4 && s[0] == 0xff }
	return []ClassDecl{
		{Class: ClassLenAtMax, Match: big},
		{Class: ClassLenOverCap, NotApplicable: "fixture protocol has no cap"},
		{Class: ClassNested, NotApplicable: "fixture protocol is flat"},
		{Class: ClassRepeated, Match: func(s []byte) bool { return len(s) > 8 }},
		{Class: ClassEmpty, Match: func(s []byte) bool { return len(s) == 0 }},
	}
}

// RED: a corpus without a max-length seed and without an empty message is reported
// per class. GREEN: adding both makes the report empty. Also: a class with neither
// predicate nor reason is reported, and an undeclared class is reported.
func TestCalgapMissingClassesRedGreen(t *testing.T) {
	red := [][]byte{{1, 2, 3}, make([]byte, 20)}
	got := strings.Join(MissingClasses(red, fixtureDecls(true)), "|")
	if !strings.Contains(got, "len-at-max") || !strings.Contains(got, "empty-message") {
		t.Fatalf("RED: want len-at-max and empty-message reported, got %q", got)
	}
	if strings.Contains(got, "repeated") || strings.Contains(got, "len-over-cap") {
		t.Fatalf("RED: covered or exempt class reported: %q", got)
	}
	green := append(append([][]byte{}, red...), []byte{0xff, 0xff, 0xff, 0xff}, []byte{})
	if m := MissingClasses(green, fixtureDecls(true)); len(m) != 0 {
		t.Fatalf("GREEN: want no missing class, got %v", m)
	}
	if m := MissingClasses(green, fixtureDecls(true)[:4]); len(m) != 1 || !strings.Contains(m[0], "not declared") {
		t.Fatalf("undeclared class must be reported, got %v", m)
	}
	bare := fixtureDecls(true)
	bare[1] = ClassDecl{Class: ClassLenOverCap}
	if m := MissingClasses(green, bare); len(m) != 1 || !strings.Contains(m[0], "no predicate") {
		t.Fatalf("class without predicate or reason must be reported, got %v", m)
	}
}

func TestCalgapCheckIsReportOnlyUnlessEnforced(t *testing.T) {
	var logged, fatal []string
	lf := func(f string, a ...any) { logged = append(logged, f) }
	ff := func(f string, a ...any) { fatal = append(fatal, f) }
	t.Setenv("RESGUARD_CALGAP_ENFORCE", "")
	CheckHostileClasses(lf, ff, "fx", nil, nil, fixtureDecls(true))
	if len(logged) == 0 || len(fatal) != 0 {
		t.Fatalf("report-only: want logs and no failure, got logged=%d fatal=%d", len(logged), len(fatal))
	}
	t.Setenv("RESGUARD_CALGAP_ENFORCE", "1")
	CheckHostileClasses(lf, ff, "fx", nil, nil, fixtureDecls(true))
	if len(fatal) != 1 {
		t.Fatalf("enforced: want one failure, got %d", len(fatal))
	}
}

// A class only a verified (not calibration) seed reaches is logged as VERIFIED and
// never fails, even enforcing; a class nobody reaches still fails.
func TestCalgapVerifiedOnlyClass(t *testing.T) {
	var logged, fatal []string
	lf := func(f string, a ...any) { logged = append(logged, f+"|"+strings.Join(argStrs(a), ",")) }
	ff := func(f string, a ...any) { fatal = append(fatal, f+"|"+strings.Join(argStrs(a), ",")) }
	t.Setenv("RESGUARD_CALGAP_ENFORCE", "1")
	corpus := [][]byte{{1, 2, 3}, make([]byte, 20), {}}
	verified := [][]byte{{0xff, 0xff, 0xff, 0xff}}
	CheckHostileClasses(lf, ff, "fx", corpus, verified, fixtureDecls(true))
	if len(fatal) != 0 {
		t.Fatalf("verified-only class must not fail: %v", fatal)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "CALGAP-CLASS-VERIFIED") {
		t.Fatalf("want one VERIFIED line, got %v", logged)
	}
	logged = nil
	CheckHostileClasses(lf, ff, "fx", corpus, nil, fixtureDecls(true))
	if len(fatal) != 1 || len(logged) != 1 || strings.Contains(logged[0], "VERIFIED") {
		t.Fatalf("unreached class must fail: fatal=%v logged=%v", fatal, logged)
	}
}

func argStrs(a []any) []string {
	var o []string
	for _, x := range a {
		if s, ok := x.(string); ok {
			o = append(o, s)
		}
	}
	return o
}
