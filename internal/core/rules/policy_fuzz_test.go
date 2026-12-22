package rules

import (
	"strings"
	"testing"
	"unicode"

	"github.com/keyorixhq/keyorix/internal/fuzzutil"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// FuzzSecretValuePolicyValidate fuzzes SecretValuePolicy.Validate over arbitrary
// value bytes. The value comes from whatever a client writes at secret
// create/rotate time, so it is fully attacker-controlled — including invalid
// UTF-8, which flows through strings.ToLower/TrimSpace here. The check must never
// panic, and it must never reject a value it was told to ignore.
//
// Invariants: (a) never panics; (b) a DISABLED policy accepts every input (the
// opt-out must be absolute — a disabled quality gate can't start rejecting
// writes); (c) an ENABLED policy with a positive MinLength rejects any value
// shorter than that many BYTES (len(value), matching the implementation).
func FuzzSecretValuePolicyValidate(f *testing.F) {
	const minLen = 8
	enabled := SecretValuePolicy{
		Enabled:       true,
		MinLength:     minLen,
		RejectCommon:  true,
		ExtraDenylist: []string{"corp-shared", "Rotate-Me"},
	}
	disabled := DefaultSecretValuePolicy() // Enabled == false

	seeds := [][]byte{
		nil, {}, []byte("x"), []byte("changeme"), []byte("CHANGEME"),
		[]byte("  changeme  "), []byte("corp-shared"), []byte("a-strong-enough-value"),
		[]byte("\xff\xfe\x00weird"), []byte("1234567"), []byte("12345678"),
		[]byte("abcdefgh"), []byte("abcdefg"), []byte("rotate-me"), []byte("ROTATE-ME  "), []byte("  Corp-Shared"), []byte("CHANGEME12"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, value []byte) {
		var errDisabled, errEnabled error
		fuzzutil.Guard(t.Fatalf, "SecretValuePolicy.Validate", func() {
			errDisabled = disabled.Validate(value)
			errEnabled = enabled.Validate(value)
		})
		if errDisabled != nil {
			t.Fatalf("disabled SecretValuePolicy rejected a value (len=%d): %v", len(value), errDisabled)
		}
		if len(value) < minLen && errEnabled == nil {
			t.Fatalf("enabled SecretValuePolicy accepted a %d-byte value below the %d-byte minimum", len(value), minLen)
		}
		// Reference: a value of at least minLen bytes is rejected exactly when its
		// trimmed, lower-cased form is on the built-in or configured denylist.
		norm := strings.ToLower(strings.TrimSpace(string(value)))
		listed := commonWeakValues[norm] || norm == "corp-shared" || norm == "rotate-me"
		if len(value) >= minLen {
			if listed && errEnabled == nil {
				t.Fatalf("enabled SecretValuePolicy accepted denylisted value %q", norm)
			}
			if !listed && errEnabled != nil {
				t.Fatalf("enabled SecretValuePolicy rejected an acceptable %d-byte value: %v", len(value), errEnabled)
			}
		}
	})
}

// FuzzPasswordPolicyValidate fuzzes PasswordPolicy.Validate over arbitrary
// password strings against the conservative DefaultPasswordPolicy (ADR-025). The
// per-rune classification loop (unicode.IsUpper/IsPunct/IsSymbol/...) runs over
// fully attacker-controlled, possibly invalid-UTF-8 input, and must never panic.
// A nil user is passed so the personal-info branch (guarded by user != nil) is
// skipped; that path needs its own harness with a populated user.
//
// Invariants: (a) never panics; (b) the effective minimum length cannot be
// disabled (a non-positive MinLength falls back to the built-in default), so any
// password shorter than the default minimum in BYTES must be rejected; (c) a
// password containing U+0000 is always rejected (#5812, unconditional rule), so
// the independent reference treats it as non-compliant whatever its classes.
func FuzzPasswordPolicyValidate(f *testing.F) {
	policy := DefaultPasswordPolicy()
	effectiveMin := policy.MinLength // 16, and > 0 so it is honored as-is

	seeds := []string{
		"", "short", "aaaaaaaaaaaaaaaa", "Aa1!Aa1!Aa1!Aa1!",
		"correct horse battery staple", "P@ssw0rd", "пароль-пароль-пароль",
		"\xff\xff\xff\xff", "🔐🔐🔐🔐🔐🔐🔐🔐",
		// One class missing at a time, 16+ bytes, so only that class rule can fire.
		"abcdefghijklmnop1!", "ABCDEFGHIJKLMNOP1!", "Abcdefghijklmnop!!", "Abcdefghijklmnop12",
		// Personal-info and acceptance-direction seeds.
		"Xx-Alice-Sec-9!-Zzzzzz", "Xq7!vR2#mL9$wT4%",
		// Boundary: 15 bytes with every class (just under the floor), and a space as the only special.
		"Xq7!vR2#mL9$wT4", "Xq7 vR2mL9wT4abc", "Xq7\tvR2mL9wT4abc",
		// NUL is refused unconditionally (#5812): fuzz-found input that met every other rule.
		"00\x000000000000aA ",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	// Independent class reference (Unicode range tables, not the unicode.Is* helpers the
	// implementation uses) and an acceptance-direction policy with the common list off.
	acceptPolicy := policy
	acceptPolicy.RejectCommonPasswords = false
	refUser := &models.User{Username: "alice-sec"}

	f.Fuzz(func(t *testing.T, pw string) {
		var err error
		fuzzutil.Guard(t.Fatalf, "PasswordPolicy.Validate", func() {
			err = policy.Validate(pw, nil)
		})
		if len(pw) < effectiveMin && err == nil {
			t.Fatalf("DefaultPasswordPolicy accepted a %d-byte password below the %d-byte floor: %q", len(pw), effectiveMin, pw)
		}

		var up, lo, dg, sp bool
		for _, r := range pw {
			switch {
			case unicode.Is(unicode.Lu, r):
				up = true
			case unicode.Is(unicode.Ll, r):
				lo = true
			case unicode.Is(unicode.Nd, r):
				dg = true
			case unicode.In(r, unicode.P, unicode.S) || unicode.Is(unicode.White_Space, r):
				sp = true
			}
		}
		personal := strings.Contains(strings.ToLower(pw), refUser.Username)
		var errAccept error
		fuzzutil.Guard(t.Fatalf, "PasswordPolicy.Validate(user)", func() {
			errAccept = acceptPolicy.Validate(pw, refUser)
		})
		hasNUL := strings.ContainsRune(pw, 0)
		wantOK := len(pw) >= effectiveMin && up && lo && dg && sp && !personal && !hasNUL
		switch {
		case !wantOK && errAccept == nil:
			t.Fatalf("PASSWORD POLICY accepted %q (len=%d upper=%v lower=%v digit=%v special=%v personal=%v nul=%v)", pw, len(pw), up, lo, dg, sp, personal, hasNUL)
		case wantOK && errAccept != nil:
			t.Fatalf("PASSWORD POLICY rejected a compliant password %q: %v", pw, errAccept)
		}
	})
}
