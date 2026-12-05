package hostile

import (
	"bytes"
	"testing"
)

func TestKnownAzcoreNestedErrorBody(t *testing.T) {
	deep := bytes.Repeat([]byte("["), 1000)
	shallow := bytes.Repeat([]byte("["), 999)
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
		want   bool
	}{
		{"4xx deep", 404, deep, true},
		{"5xx deep", 502, deep, true},
		// fuzz-corpus#263: status 375 is not a success for azcore, so it builds the error body.
		{"3xx deep", 375, deep, true},
		{"non-200 2xx deep", 201, deep, true},
		{"200 deep is a normal body, not exempt", 200, deep, false},
		{"shallow", 404, shallow, false},
		{"non-bracket byte before depth", 404, append([]byte("x"), deep...), false},
		{"trailing junk after depth", 375, append(append([]byte{}, deep...), "0n\xf0\xac\xbc"...), true},
	} {
		if got := KnownAzcoreNestedErrorBody(tc.status, tc.body); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
