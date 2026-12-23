package faultops

import "testing"

// TestErrorClassKnownRow_WildcardSkipsModes pins that a what="*" row covers
// the faulted methods of its op and never a request-class ("mode:") key.
func TestErrorClassKnownRow_WildcardSkipsModes(t *testing.T) {
	t.Parallel()
	row := errorClassKnownRow{op: "X", what: "*"}
	for _, tc := range []struct {
		key  string
		want bool
	}{
		{"X|GetSecret", true},
		{"Y|GetSecret", false},
		{"X|" + errorClassModeSuffix + "no-credential", false},
		{"X|" + errorClassModeSuffix + "no-privilege", false},
	} {
		if got := row.matches(tc.key); got != tc.want {
			t.Errorf("row (X,*) matches %q = %v, want %v", tc.key, got, tc.want)
		}
	}
	named := errorClassKnownRow{op: "X", what: errorClassModeSuffix + "no-privilege"}
	if !named.matches("X|" + errorClassModeSuffix + "no-privilege") {
		t.Error("a row naming the mode must match that mode's key")
	}
	if named.matches("X|" + errorClassModeSuffix + "no-credential") {
		t.Error("a row naming one mode must not match another")
	}
}
