package core

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
)

// Published-vector oracle for validateTOTPStep.
//
// FuzzValidateTOTPStep compares the verifier with an in-file RFC 4226 reference.
// This file adds the other half: the published values themselves, run through the
// same function. The vectors are the ones already in internal/libconformance
// (totp_mutation_fuzz_test.go), copied, not recomputed:
//   - RFC 4226 Appendix D: HMAC-SHA-1, six digits, counters 0..9, key
//     "12345678901234567890".
//   - RFC 6238 Appendix B, SHA-1 column: eight digits, 30 s step, the same key.
//     Keyorix checks six digits; RFC 4226 section 5.3 reduces one 31-bit value
//     modulo 10^digits, so the six-digit code is the last six digits of the
//     published eight-digit code (94287082 -> 287082, which is also the Appendix D
//     value for counter 1; TestPublishedTOTPVectorsAreConsistent checks that
//     overlap).
//
// A published code is a valid vector at a clock when its step is within one step
// of the clock's step (the window validateTOTPStep implements) and must then
// return exactly that step. At any other clock it is an invalid vector and must
// be refused. Digit-mutated, truncated, extended and empty variants of every
// published code are invalid vectors too. A row whose mutated code happens to be a
// real code of the window is dropped (counted, not silently): the independent
// refHOTP decides that, never the code under test.
//
// What this does not cover: the SHA-256 and SHA-512 columns (Keyorix is SHA-1
// only), the secret-decoding tolerance and the FIPS refusal path (see
// totp_window_fuzz_test.go).

var publishedTOTPKey = []byte("12345678901234567890")

// publishedTOTPPair is one published (step, six-digit code) value.
type publishedTOTPPair struct {
	step int64
	code string
	src  string
}

// rfc4226AppendixD are the HOTP values for counters 0..9.
var rfc4226AppendixD = [...]string{
	"755224", "287082", "359152", "969429", "338314",
	"254676", "287922", "162583", "399871", "520489",
}

// rfc6238AppendixBSHA1 are the eight-digit SHA-1 codes at the published times.
var rfc6238AppendixBSHA1 = [...]struct {
	unix int64
	code string
}{
	{59, "94287082"},
	{1111111109, "07081804"},
	{1111111111, "14050471"},
	{1234567890, "89005924"},
	{2000000000, "69279037"},
	{20000000000, "65353130"},
}

// publishedTOTPPairs merges both tables by step. The two tables overlap at step 1.
func publishedTOTPPairs() []publishedTOTPPair {
	var out []publishedTOTPPair
	for c, code := range rfc4226AppendixD {
		out = append(out, publishedTOTPPair{step: int64(c), code: code, src: fmt.Sprintf("rfc4226 D counter %d", c)})
	}
	for _, v := range rfc6238AppendixBSHA1 {
		step := v.unix / rfcTOTPPeriod
		six := v.code[len(v.code)-6:]
		dup := false
		for _, p := range out {
			if p.step == step {
				dup = true
			}
		}
		if !dup {
			out = append(out, publishedTOTPPair{step: step, code: six, src: fmt.Sprintf("rfc6238 B t=%d", v.unix)})
		}
	}
	return out
}

// publishedTOTPClocks are the clocks every pair is presented at: the first and
// last second of steps 0..11 and the published times themselves.
func publishedTOTPClocks() []int64 {
	var out []int64
	for s := int64(0); s < 12; s++ {
		out = append(out, s*rfcTOTPPeriod, s*rfcTOTPPeriod+rfcTOTPPeriod-1)
	}
	for _, v := range rfc6238AppendixBSHA1 {
		out = append(out, v.unix)
	}
	return out
}

// windowHas reports whether code is the real code of a step in [s-1, s+1].
func windowHas(code string, s int64) bool {
	for d := int64(-1); d <= 1; d++ {
		if s+d >= 0 && refHOTP(publishedTOTPKey, uint64(s+d)) == code {
			return true
		}
	}
	return false
}

// publishedTOTPVectorRun is the result of one pass over the published vectors.
type publishedTOTPVectorRun struct {
	Ran, Dropped int
	Failures     []string
}

// checkPublishedTOTPVectors runs every published vector through validate.
func checkPublishedTOTPVectors(validate validateStepFn) publishedTOTPVectorRun {
	var run publishedTOTPVectorRun
	secret := b32secret(publishedTOTPKey)
	fail := func(format string, a ...any) {
		run.Failures = append(run.Failures, fmt.Sprintf(format, a...))
	}
	for _, p := range publishedTOTPPairs() {
		for _, clock := range publishedTOTPClocks() {
			s := clock / rfcTOTPPeriod
			now := time.Unix(clock, 0).UTC()
			inWindow := p.step >= s-1 && p.step <= s+1
			if !inWindow && windowHas(p.code, s) {
				run.Dropped++ // an out-of-window published code that is also a real in-window code
				continue
			}
			run.Ran++
			got, ok := validate(secret, p.code, now)
			switch {
			case inWindow && !ok:
				fail("%s: valid vector refused at clock %d", p.src, clock)
			case inWindow && got != p.step:
				fail("%s: accepted at clock %d with step %d, want %d", p.src, clock, got, p.step)
			case !inWindow && ok:
				fail("%s: invalid vector (step %d, clock step %d) accepted at clock %d", p.src, p.step, s, clock)
			}
		}
		// Invalid variants, presented at the clock that makes the original valid.
		clock := p.step*rfcTOTPPeriod + 7
		s := p.step
		now := time.Unix(clock, 0).UTC()
		var variants []string
		for i := 0; i < len(p.code); i++ {
			b := []byte(p.code)
			b[i] = '0' + (b[i]-'0'+1)%10
			variants = append(variants, string(b))
		}
		variants = append(variants, p.code[:5], p.code[:3], p.code+"0", "0"+p.code, "")
		for _, v := range variants {
			if windowHas(strings.TrimSpace(v), s) {
				run.Dropped++
				continue
			}
			run.Ran++
			if _, ok := validate(secret, v, now); ok {
				fail("%s: invalid variant %q accepted at clock %d", p.src, v, clock)
			}
		}
	}
	return run
}

// TestPublishedTOTPVectorsAreConsistent: the independent reference and the two
// published tables agree with each other, so a failure in the oracle below can only
// come from validateTOTPStep.
func TestPublishedTOTPVectorsAreConsistent(t *testing.T) {
	for _, p := range publishedTOTPPairs() {
		if got := refHOTP(publishedTOTPKey, uint64(p.step)); got != p.code {
			t.Errorf("%s: reference gives %s, published value is %s", p.src, got, p.code)
		}
	}
	if got, want := len(publishedTOTPPairs()), len(rfc4226AppendixD)+len(rfc6238AppendixBSHA1)-1; got != want {
		t.Errorf("merged pairs = %d, want %d (RFC 4226 and RFC 6238 overlap at step 1 only)", got, want)
	}
}

// TestValidateTOTPStepPublishedVectors: valid published vectors accept with the
// published step, invalid ones (out of window, mutated, truncated, extended, empty)
// are refused.
func TestValidateTOTPStepPublishedVectors(t *testing.T) {
	run := checkPublishedTOTPVectors(realValidateStep)
	t.Logf("published vectors: ran=%d dropped(collision with a real window code)=%d failures=%d", run.Ran, run.Dropped, len(run.Failures))
	if run.Ran < 500 {
		t.Fatalf("only %d vectors ran: the table shrank", run.Ran)
	}
	for i, f := range run.Failures {
		if i == 10 {
			t.Errorf("... and %d more", len(run.Failures)-i)
			break
		}
		t.Error(f)
	}
}

// FuzzValidateTOTPStepPublishedVectors mutates a published vector (which pair, how
// far the clock is from it, a digit, a truncation or an extension) and requires: the
// unmutated vector within one step accepts with the published step; whatever else is
// presented is accepted only if it is a real code of the window (the independent
// reference decides) and then returns the step that produced it; nothing panics.
func FuzzValidateTOTPStepPublishedVectors(f *testing.F) {
	for i := range publishedTOTPPairs() {
		f.Add(uint8(i), int8(0), uint8(7), uint8(0), uint8(0), "")
		f.Add(uint8(i), int8(1), uint8(7), uint8(0), uint8(29), "")
		f.Add(uint8(i), int8(2), uint8(7), uint8(0), uint8(3), "")
		f.Add(uint8(i), int8(0), uint8(3), uint8(5), uint8(11), "")
		f.Add(uint8(i), int8(0), uint8(6), uint8(0), uint8(0), "0")
		f.Add(uint8(i), int8(-1), uint8(5), uint8(9), uint8(0), "")
	}
	f.Fuzz(func(t *testing.T, idx uint8, stepOff int8, kind, digit, sub uint8, extra string) {
		pairs := publishedTOTPPairs()
		p := pairs[int(idx)%len(pairs)]
		off := int64(stepOff) % 5
		s := p.step + off
		if s < 0 {
			return
		}
		now := time.Unix(s*rfcTOTPPeriod+int64(sub%rfcTOTPPeriod), 0).UTC()
		code := p.code
		mutated := true
		switch k := int(kind % 8); {
		case k < 6:
			b := []byte(code)
			b[k] = '0' + digit%10
			code = string(b)
			mutated = code != p.code
		case k == 6:
			code += extra
			mutated = extra != ""
		case k == 7:
			mutated = false
		}
		fuzzutil.Guard(t.Fatalf, "validateTOTPStep", func() {
			got, ok := realValidateStep(b32secret(publishedTOTPKey), code, now)
			trimmed := strings.TrimSpace(code)
			want := isTOTPShaped(code) && windowHas(trimmed, s)
			if ok != want {
				t.Errorf("PUBLISHED-VECTOR ORACLE: %s mutated=%v off=%d code=%q: accepted=%v, want %v", p.src, mutated, off, code, ok, want)
				return
			}
			if !mutated && off >= -1 && off <= 1 && (!ok || got != p.step) {
				t.Errorf("PUBLISHED-VECTOR ORACLE: valid vector %s at offset %d: accepted=%v step=%d, want step %d", p.src, off, ok, got, p.step)
			}
			if ok && refHOTP(publishedTOTPKey, uint64(got)) != trimmed {
				t.Errorf("PUBLISHED-VECTOR ORACLE: returned step %d does not produce code %q", got, trimmed)
			}
		})
	})
}
