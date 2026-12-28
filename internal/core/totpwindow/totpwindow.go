package totpwindow

import (
	"crypto/subtle"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// totpPeriod is the TOTP step length in seconds.
const totpPeriod = 30

// Period is the TOTP step length in seconds; core's enrolment and its clock
// arithmetic read it from here.
const Period = totpPeriod

// ValidateStep verifies code against the current step and ±1 skew of now and, on a match,
// returns the matched time-step (unix/period) so the caller can enforce single-use
// (anti-replay). Unlike validateTOTP it identifies WHICH step matched.
func ValidateStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if code == "" {
		return 0, false
	}
	now = now.UTC()
	for _, delta := range []int64{0, -1, 1} {
		t := now.Add(time.Duration(delta*totpPeriod) * time.Second)
		expected, err := totp.GenerateCodeCustom(secret, t, totp.ValidateOpts{
			Period: totpPeriod, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return t.Unix() / totpPeriod, true
		}
	}
	return 0, false
}
