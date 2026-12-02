package bundleverify

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestVerify_DamagedTailIsErrDamagedTail pins the sentinel callers can match on.
// Kept apart from TestVerify_RefusesDamagedArchiveTail so that test fails by
// assertion, not by build error, against a tree without ErrDamagedTail.
func TestVerify_DamagedTailIsErrDamagedTail(t *testing.T) {
	bundle, reg, _ := signedBundle(t, map[string]string{"bin/keyorix": strings.Repeat("a", 100)}, "1.2.0", "release-1", "")
	damaged := bytes.Clone(bundle)
	damaged[len(damaged)-8] ^= 0x01 // CRC-32 field of the gzip trailer
	if _, err := Verify(bytes.NewReader(damaged), reg); !errors.Is(err, ErrDamagedTail) {
		t.Fatalf("err=%v, want ErrDamagedTail", err)
	}
}
