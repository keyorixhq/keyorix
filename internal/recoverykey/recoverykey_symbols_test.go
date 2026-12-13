package recoverykey

import (
	"bytes"
	"testing"
)

// GenerateSymbols yields keys Verify accepts, and HashNormalized is the same
// verifier Hash computes from the grouped, re-typed form.
func TestGenerateSymbols_VerifiesLikeGenerate(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		sym, err := GenerateSymbols()
		if err != nil {
			t.Fatalf("GenerateSymbols: %v", err)
		}
		if !wellFormed(string(sym)) {
			t.Fatalf("GenerateSymbols produced a malformed key %q", sym)
		}
		if seen[string(sym)] {
			t.Fatalf("GenerateSymbols repeated a key")
		}
		seen[string(sym)] = true
		grouped := group(string(sym))
		if !groupedForm.MatchString(grouped) {
			t.Fatalf("grouped form %q does not match Generate's", grouped)
		}
		h := HashNormalized(sym)
		if h != Hash(grouped) || h != Hash(string(bytes.ToLower(sym))) {
			t.Fatalf("HashNormalized differs from Hash of the grouped or lower-case form")
		}
		if !Verify(grouped, h) {
			t.Fatalf("Verify rejects a GenerateSymbols key")
		}
	}
}
