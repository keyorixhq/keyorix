package oapiruntime

import (
	"testing"

	openapi_types "github.com/oapi-codegen/runtime/types"
)

// Guards the fix for #4797 (oapi-codegen/runtime#200, released in v1.10.0):
// (*Email).UnmarshalJSON must not accept a quoted local part it cannot marshal
// back. It either rejects the input or, if a later release chooses to support
// quoted local parts, the value must survive a marshal and unmarshal round trip.
func TestUpstreamEmailQuotedLocalPartStaysFixed(t *testing.T) {
	for _, in := range []string{
		`"\"a b\"@example.com"`,
		`"\"a@b\"@x.com"`,
		`"\" 0\"@0"`,
	} {
		var e1 openapi_types.Email
		if err := e1.UnmarshalJSON([]byte(in)); err != nil {
			continue // rejected up front: the v1.10.0 behaviour
		}
		b, err := e1.MarshalJSON()
		if err != nil {
			t.Fatalf("UnmarshalJSON(%s) accepted %q but MarshalJSON fails: %v (upstream regression of #4797)", in, string(e1), err)
		}
		var e2 openapi_types.Email
		if err := e2.UnmarshalJSON(b); err != nil || e1 != e2 {
			t.Fatalf("round trip of %s changed the value: %q -> %q (err %v)", in, string(e1), string(e2), err)
		}
	}
}
