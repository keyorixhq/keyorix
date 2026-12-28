package vaultsource

import (
	"errors"
	"strings"
	"testing"
)

// TestWithinTokenLimit pins the boundary of the token count read uses: exactly limit tokens
// pass, one more is refused, a long string is one token, duplicate names and invalid UTF-8
// (which encoding/json accepts) are counted like any other token, and an answer that is not one
// complete JSON value is an error, never a pass.
func TestWithinTokenLimit(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		limit   int
		want    bool
		wantErr bool
	}{
		{`{"a":"b"}`, 4, true, false},  // { "a" "b" }
		{`{"a":"b"}`, 3, false, false}, // one token past the limit
		{`[1,2,3]`, 5, true, false},
		{`[1,2,3]`, 4, false, false},
		{`"` + strings.Repeat("x", 1<<20) + `"`, 1, true, false},
		{`{"a":"x","a":"y"}`, 6, true, false}, // duplicate name: counted, not a stop
		{`{"a":"x","a":"y"}`, 5, false, false},
		{"{\"a\":\"\xff\"}", 4, true, false}, // invalid UTF-8: counted, not a stop
		{"{\"a\":\"\xff\"}", 3, false, false},
		{`{"a":`, 10, false, true}, // truncated
		{`{"a":"b"}x`, 10, false, true},
		{`{"a" "b"}`, 10, false, true},
		{``, 10, false, true},
	} {
		got, err := withinTokenLimit([]byte(tc.raw), tc.limit)
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("withinTokenLimit(%.20q, %d) = %v, %v; want %v, error %v", tc.raw, tc.limit, got, err, tc.want, tc.wantErr)
		}
		if err != nil && !errors.Is(err, errInvalidReadJSON) {
			t.Errorf("withinTokenLimit(%.20q, %d) error = %v, want errInvalidReadJSON", tc.raw, tc.limit, err)
		}
	}
}
