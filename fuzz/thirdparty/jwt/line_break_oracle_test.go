package jwthostile

import (
	"encoding/base64"
	"slices"
	"testing"
)

// TestStrictDecode_RejectsLineBreaksInAnySegment pins the reference decoder's
// treatment of CR and LF: they are outside the base64url alphabet (RFC 7515 §2),
// yet Go's base64 decoder skips them even under Strict(), so the reference must
// reject them itself (as b64-invalid) in the header, payload and signature
// segments, and the differential must then agree with the parser under test.
func TestStrictDecode_RejectsLineBreaksInAnySegment(t *testing.T) {
	h := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	hdr, pl := h(`{"alg":"RS256"}`), h(`{"sub":"x","exp":1,"iat":1}`)

	// Control: the same shape without a line break is accepted by the reference.
	if r := strictDecode(hdr + "." + pl + ".c2ln"); !r.accept {
		t.Fatalf("control token rejected by reference decoder: %v", r.reasons)
	}

	for _, lb := range []string{"\r", "\n", "\r\n"} {
		cases := map[string]string{
			"header":    hdr[:6] + lb + hdr[6:] + "." + pl + ".c2ln",
			"payload":   hdr + "." + pl[:4] + lb + pl[4:] + ".c2ln",
			"signature": hdr + "." + pl + ".c2" + lb + "ln",
		}
		for name, tok := range cases {
			t.Run(name+"/"+base64.RawURLEncoding.EncodeToString([]byte(lb)), func(t *testing.T) {
				r := strictDecode(tok)
				if r.accept || !slices.Contains(r.reasons, rB64Invalid) {
					t.Fatalf("reference decoder must reject with %q, got accept=%v reasons=%v", rB64Invalid, r.accept, r.reasons)
				}
				differentialCheck(t, tok)
			})
		}
	}
}
