package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The NUL scan itself (nulscan.JSONHasNUL) and its fuzz target live in
// server/middleware/nulscan. What stays here is the end-to-end check that the real
// RejectNULInput middleware stops a body the handlers' JSON decode would read a
// NUL from. decodedHasNUL, handlerSeesNUL and nulSeeds are copies of the leaf test's
// (a _test.go file cannot be imported).

func decodedHasNUL(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.IndexByte(x, 0) >= 0
	case []any:
		if slices.ContainsFunc(x, decodedHasNUL) {
			return true
		}
	case map[string]any:
		for k, e := range x {
			if strings.IndexByte(k, 0) >= 0 || decodedHasNUL(e) {
				return true
			}
		}
	}
	return false
}

// handlerSeesNUL is the consumer's parse step: the same decode the handlers use.
// A struct decode would skip unknown fields, so decode into any, the superset of
// every field a handler could bind.
func handlerSeesNUL(body []byte) bool {
	var v any
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&v); err != nil {
		return false
	}
	return decodedHasNUL(v)
}

// nulScanDifferential returns true when the scan MISSES a NUL the decoder sees.
var nulSeeds = []string{
	`{"a":"x"}`,
	"{\"a\":\"x\x00y\"}",
	`{"a":"x\u0000y"}`,
	`{"a\u0000":1}`,
	`{"a":"x\\u0000y"}`,    // escaped backslash then text: not a NUL
	`{"a":"x\\\u0000y"}`,   // escaped backslash then a real escape
	`{"a":"x\\\\\u0000y"}`, // two escaped backslashes then escape
	`{"a":["\u0000"]}`,
	`{"a":{"b":"\u0000"}}`,
	`{"a":"\u0000"}{"b":1}`,
	`{"a":"\U0000"}`,  // invalid escape: decode refuses
	`{"a":"\u00000"}`, // NUL followed by a digit
	`{"a":"\u0000\u0000"}`,
	`"\u0000"`,
	"\"\x00\"",
}

// TestValidateUseNULScan_EndToEnd runs the real middleware and a decoding
// handler: whenever the handler's decode would see a NUL, the handler must not
// run (effect, not return value).
func TestValidateUseNULScan_EndToEnd(t *testing.T) {
	for _, s := range nulSeeds {
		reached := false
		h := RejectNULInput(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			b, _ := io.ReadAll(r.Body)
			if handlerSeesNUL(b) {
				t.Errorf("handler decode sees a NUL that passed the middleware (seed len %d)", len(s))
			}
		}))
		req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(s))
		h.ServeHTTP(httptest.NewRecorder(), req)
		_ = reached
	}
}
