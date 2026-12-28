package totpwindow

import (
	"strings"
	"testing"
	"time"
)

// Planted defects for the published-vector oracle in published_vectors_test.go:
// each wraps the real verifier and loosens exactly one rule. The oracle must fail on
// every one; the control must stay green. Production code is not edited: the loosened
// verifiers live here and are passed to the same checker as validateTOTPStep.

// plantedTOTPWiderWindow accepts one more step on either side.
func plantedTOTPWiderWindow(secret, code string, now time.Time) (int64, bool) {
	for _, d := range []int64{0, -1, 1, -2, 2} {
		if step, ok := realValidateStep(secret, code, now.Add(time.Duration(d*rfcTOTPPeriod)*time.Second)); ok {
			return step, true
		}
	}
	return 0, false
}

// plantedTOTPLastDigitIgnored accepts any last digit.
func plantedTOTPLastDigitIgnored(secret, code string, now time.Time) (int64, bool) {
	if c := strings.TrimSpace(code); len(c) == 6 {
		for d := byte('0'); d <= '9'; d++ {
			if step, ok := realValidateStep(secret, c[:5]+string(d), now); ok {
				return step, true
			}
		}
	}
	return realValidateStep(secret, code, now)
}

// plantedTOTPPrefixAccepted accepts a prefix of three or more digits of a real
// window code.
func plantedTOTPPrefixAccepted(secret, code string, now time.Time) (int64, bool) {
	if key, ok := libDecode(secret); ok {
		c := strings.TrimSpace(code)
		s := now.Unix() / rfcTOTPPeriod
		for d := int64(-1); d <= 1; d++ {
			if s+d >= 0 && len(c) >= 3 && strings.HasPrefix(refHOTP(key, uint64(s+d)), c) {
				return s + d, true
			}
		}
	}
	return realValidateStep(secret, code, now)
}

// plantedTOTPStepIsNow returns the clock's step instead of the matched step, which
// is the value replay protection marks as used.
func plantedTOTPStepIsNow(secret, code string, now time.Time) (int64, bool) {
	if _, ok := realValidateStep(secret, code, now); ok {
		return now.Unix() / rfcTOTPPeriod, true
	}
	return 0, false
}

func TestPublishedTOTPVectorsCatchPlantedDefects(t *testing.T) {
	cases := []struct {
		name   string
		v      validateStepFn
		expect bool
	}{
		{"control/keyorix-validateTOTPStep", realValidateStep, false},
		{"planted/window-two-steps", plantedTOTPWiderWindow, true},
		{"planted/last-digit-ignored", plantedTOTPLastDigitIgnored, true},
		{"planted/prefix-accepted", plantedTOTPPrefixAccepted, true},
		{"planted/step-is-clock-step", plantedTOTPStepIsNow, true},
	}
	for _, c := range cases {
		run := checkPublishedTOTPVectors(c.v)
		t.Logf("%s: ran=%d failures=%d", c.name, run.Ran, len(run.Failures))
		for i, f := range run.Failures {
			if i == 2 {
				break
			}
			t.Logf("  caught: %s", f)
		}
		if c.expect && len(run.Failures) == 0 {
			t.Errorf("%s: published-vector oracle did not catch the planted defect", c.name)
		}
		if !c.expect && len(run.Failures) != 0 {
			t.Errorf("%s: control not green: %s", c.name, run.Failures[0])
		}
	}
}
