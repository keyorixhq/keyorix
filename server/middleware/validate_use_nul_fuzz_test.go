package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// KVALUSE-1 pair: RejectNULInput's body scan (jsonHasNUL, a byte scan) versus the
// handlers' JSON decode (encoding/json, whatever the Content-Type says).
//
// Fact compared: "some decoded string, object key included, contains U+0000".
// Oracle (nulScanDifferential): when the handlers' decode accepts the body and
// any decoded key or string value holds a NUL, the scan must have flagged it.
// The reverse (scan flags, decode sees no NUL: for example a NUL inside an
// unknown-field the decoder skips, or a body the decoder rejects) is the safe
// direction and is only counted.
//
// What this does NOT verify: path and query NUL handling (hasNUL on
// r.URL.Path/RawQuery versus the router's own path decoding); routes on the
// bodyExempt list (the value is encrypted, never matched); handlers that read a
// body with a non-JSON decoder (form, multipart, raw); a proxy that rewrites the
// body; storage behaviour for a NUL (Postgres refusal is the reason for the
// middleware, not exercised here).

func decodedHasNUL(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.IndexByte(x, 0) >= 0
	case []any:
		for _, e := range x {
			if decodedHasNUL(e) {
				return true
			}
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
func nulScanDifferential(scan func([]byte) bool, body []byte) bool {
	return handlerSeesNUL(body) && !scan(body)
}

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

func FuzzValidateUseNULScan(f *testing.F) {
	for _, s := range nulSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if nulScanDifferential(jsonHasNUL, body) {
			t.Fatalf("VALIDATE-USE NUL: jsonHasNUL missed a NUL the JSON decoder produces (len=%d; bytes not logged)", len(body))
		}
	})
}

// Planted scanners: each reads the body differently from the decoder.
func plantedRawByteOnly(b []byte) bool { return bytes.IndexByte(b, 0) >= 0 }

// plantedNoEscapeParity treats any backslash directly before `\u0000` as an
// escape, ignoring that an even run of backslashes does not escape it.
func plantedNoEscapeParity(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	const esc = `\u0000`
	for off := 0; ; {
		i := bytes.Index(b[off:], []byte(esc))
		if i < 0 {
			return false
		}
		i += off
		if i == 0 || b[i-1] != '\\' {
			return true
		}
		off = i + 1
	}
}

func TestValidateUseNULScan_SeedsGreenOnRealScan(t *testing.T) {
	for _, s := range nulSeeds {
		if nulScanDifferential(jsonHasNUL, []byte(s)) {
			t.Errorf("seed %q: scan missed a NUL the decoder sees", s)
		}
	}
	// the seed set must contain bodies the decoder really reads as NUL, or the
	// oracle is vacuous
	n := 0
	for _, s := range nulSeeds {
		if handlerSeesNUL([]byte(s)) {
			n++
		}
	}
	if n < 6 {
		t.Fatalf("only %d seeds carry a decoded NUL; oracle would be vacuous", n)
	}
}

func TestValidateUseNULScan_RedProofPlantedScanners(t *testing.T) {
	for name, scan := range map[string]func([]byte) bool{
		"raw-byte-only":    plantedRawByteOnly,
		"no-escape-parity": plantedNoEscapeParity,
	} {
		caught := false
		for _, s := range nulSeeds {
			if nulScanDifferential(scan, []byte(s)) {
				caught = true
			}
		}
		if !caught {
			t.Errorf("planted scanner %s not caught by any seed", name)
		}
	}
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
