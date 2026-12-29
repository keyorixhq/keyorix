package vaultsource

import (
	"context"
	"testing"
)

// TestWalk_FlagsJSONEncodedFields pins which entries carry the JSONEncoded flag the plan note counts:
// the non-string fields, never a plain string.
func TestWalk_FlagsJSONEncodedFields(t *testing.T) {
	srv := fakeKV(t, 2, structuredFields, nil)
	c, err := New(context.Background(), Config{Addr: srv.URL, Mount: "secret", Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	entries, _, err := c.Walk(context.Background(), "", false)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	for _, e := range entries {
		want := e.Field != "s"
		if e.JSONEncoded != want {
			t.Errorf("field %q JSONEncoded = %v, want %v", e.Field, e.JSONEncoded, want)
		}
	}
}
