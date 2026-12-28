package totpwindow

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 reference implementation, mirrors the verifier under test
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// Test helpers shared by the published-vector target and its planted-defect test.
// refHOTP, b32secret, validateStepFn and rfcTOTPPeriod are copies of the ones in
// internal/core/totp_window_fuzz_test.go (a _test.go file cannot be imported, and that
// file belongs to FuzzValidateTOTPStep, which stays in core). The oracle writes the
// period out on purpose and never reads Period, so a change to the constant moves
// the code and not its oracle.

const rfcTOTPPeriod = 30

type validateStepFn func(secret, code string, now time.Time) (int64, bool)

func realValidateStep(secret, code string, now time.Time) (int64, bool) {
	return ValidateStep(secret, code, now)
}

// refHOTP is RFC 4226 section 5 with 6 digits.
func refHOTP(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key) // #nosec G401
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off]&0x7f) << 24) | (uint32(sum[off+1]) << 16) | (uint32(sum[off+2]) << 8) | uint32(sum[off+3])
	return fmt.Sprintf("%06d", v%1_000_000)
}

func b32secret(key []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
}

// isTOTPShaped copies the six-digit shape rule of internal/core.isTOTPShaped (trimmed,
// exactly six ASCII digits); the oracle states the rule itself.
func isTOTPShaped(code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// libDecode mirrors the secret tolerance the library documents (surrounding space,
// missing padding, lower case); copy of the one in totp_window_fuzz_test.go.
func libDecode(secret string) ([]byte, bool) {
	secret = strings.TrimSpace(secret)
	if n := len(secret) % 8; n != 0 {
		secret += strings.Repeat("=", 8-n)
	}
	b, err := base32.StdEncoding.DecodeString(strings.ToUpper(secret))
	return b, err == nil
}
