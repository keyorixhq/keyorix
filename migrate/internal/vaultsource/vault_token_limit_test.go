package vaultsource

import (
	"strings"
	"testing"
)

// TestWithinTokenLimit pins the boundary of the token count read uses: exactly limit tokens
// pass, one more is refused, a long string is one token, and invalid JSON within the limit is
// left to the decode that follows.
func TestWithinTokenLimit(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		limit int
		want  bool
	}{
		{`{"a":"b"}`, 4, true},  // { "a" "b" }
		{`{"a":"b"}`, 3, false}, // one token past the limit
		{`[1,2,3]`, 5, true},
		{`[1,2,3]`, 4, false},
		{`"` + strings.Repeat("x", 1<<20) + `"`, 1, true},
		{`{"a":`, 10, true}, // truncated: the decode reports it
		{``, 0, true},
	} {
		if got := withinTokenLimit([]byte(tc.raw), tc.limit); got != tc.want {
			t.Errorf("withinTokenLimit(%.20q, %d) = %v, want %v", tc.raw, tc.limit, got, tc.want)
		}
	}
}
