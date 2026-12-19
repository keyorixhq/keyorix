package timingct

import (
	"crypto/rand"
	"crypto/subtle"
	"strconv"
	"testing"
)

// controlSecret is the comparison secret for the controls (32 bytes, like a digest).
func controlSecret(t testing.TB) []byte {
	t.Helper()
	s := make([]byte, 32)
	if _, err := rand.Read(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// earlyExitEqual is the deliberately short-circuiting comparison the oracle must flag.
//
//go:noinline
func earlyExitEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var sink bool

// TestControl_EarlyExitIsFlagged: the planted early-exit comparison must be flagged.
func TestControl_EarlyExitIsFlagged(t *testing.T) {
	secret := controlSecret(t)
	res := Run(t, Target{
		Name:  "control/early-exit",
		Fixed: NearMatch(secret),
		Op:    func(in []byte) { sink = earlyExitEqual(in, secret) },
	}, Config{})
	if !res.Leak {
		t.Fatalf("planted early-exit comparison was not flagged: %s", res)
	}
}

// TestControl_ConstantTimeIsNotFlagged: crypto/subtle.ConstantTimeCompare must not be.
func TestControl_ConstantTimeIsNotFlagged(t *testing.T) {
	secret := controlSecret(t)
	res := Run(t, Target{
		Name:  "control/subtle",
		Fixed: NearMatch(secret),
		Op:    func(in []byte) { sink = subtle.ConstantTimeCompare(in, secret) == 1 },
	}, Config{})
	if res.Leak {
		t.Fatalf("constant-time comparison was flagged: %s", res)
	}
}

// TestControl_StringEqualityScale records where the plain string comparison becomes
// visible. A 4096-byte near-match against a first-byte mismatch must be flagged (the
// compare really does less work); the 64-byte case is logged only, because the runtime
// compares 64 bytes in one or two vector steps and the difference is below the floor.
func TestControl_StringEqualityScale(t *testing.T) {
	for _, n := range []int{64, 4096} {
		secret := string(controlSecretN(t, n))
		res := Run(t, Target{
			Name:  "control/string-eq-" + strconv.Itoa(n),
			Fixed: NearMatch([]byte(secret)),
			Op:    func(in []byte) { sink = string(in) == secret },
		}, Config{BatchSize: 16})
		if n == 4096 && !res.Leak {
			t.Fatalf("4096-byte string equality was not flagged: %s", res)
		}
	}
}

func controlSecretN(t testing.TB, n int) []byte {
	t.Helper()
	s := make([]byte, n)
	if _, err := rand.Read(s); err != nil {
		t.Fatal(err)
	}
	return s
}
