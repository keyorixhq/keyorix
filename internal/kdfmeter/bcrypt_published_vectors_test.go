package kdfmeter_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/kdfmeter"
)

// Published-vector oracle for kdfmeter.CompareHashAndPassword, the only door every
// stored password hash goes through.
//
// The vectors are copied from golang.org/x/crypto/bcrypt/bcrypt_test.go at the
// version pinned in go.mod (module cache, no network): TestBcryptingIsCorrect,
// TestTooLongPasswordsWork (a password one byte over the 56-byte limit of Blowfish
// key setup) and invalidTests (hashes the library must refuse with a specific
// error). Nothing is recomputed. A password is a valid vector only for the hash it
// was published with; every other pairing, and every edited password, is an invalid
// vector and must be refused.
//
// Keyorix adds one rule on top: a hash declaring a cost above MaxCompareCost is
// refused before any key derivation (covered by cost_ceiling_test.go with a fresh
// hash; here the published hash is reused with its cost field rewritten).
//
// What this does not cover: GenerateFromPassword output (random salt, so no
// known answer), and passwords containing NUL, which are outside this oracle's
// domain.

type publishedBcryptVector struct {
	name     string
	hash     string
	password string
}

var (
	// TestBcryptingIsCorrect: password "allmine", salt XajjQvNhvvRt5GSeFk1xFe, cost 10.
	bcryptVecShort = publishedBcryptVector{"bcrypt_test.go TestBcryptingIsCorrect", "$2a$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga", "allmine"}
	// TestTooLongPasswordsWork: 57-byte password, same salt, cost 10.
	bcryptVecLong = publishedBcryptVector{"bcrypt_test.go TestTooLongPasswordsWork", "$2a$10$XajjQvNhvvRt5GSeFk1xFe5l47dONXg781AmZtd869sO8zfsHuw7C", "012345678901234567890123456789012345678901234567890123456"}
)

var publishedBcryptValid = []publishedBcryptVector{bcryptVecShort, bcryptVecLong}

// publishedBcryptInvalidHashes are the hashes bcrypt_test.go invalidTests lists
// together with the error the library must give. kdfmeter passes them through.
var publishedBcryptInvalidHashes = []struct {
	hash string
	want error
}{
	{"$2a$10$fooo", bcrypt.ErrHashTooShort},
	{"$2a", bcrypt.ErrHashTooShort},
	{"$3a$10$sssssssssssssssssssssshhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh", bcrypt.HashVersionTooNewError('3')},
	{"%2a$10$sssssssssssssssssssssshhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh", bcrypt.InvalidHashPrefixError('%')},
	{"$2a$32$sssssssssssssssssssssshhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh", bcrypt.InvalidCostError(32)},
}

type bcryptCompare func(hash, password []byte) error

// checkPublishedBcryptVectors runs every published vector through cmp and returns
// the failures.
func checkPublishedBcryptVectors(t *testing.T, cmp bcryptCompare) (ran int, failures []string) {
	t.Helper()
	fail := func(format string, a ...any) { failures = append(failures, fmt.Sprintf(format, a...)) }
	for _, v := range publishedBcryptValid {
		ran++
		if err := cmp([]byte(v.hash), []byte(v.password)); err != nil {
			fail("%s: valid vector refused: %v", v.name, err)
		}
	}
	// Invalid vectors: edited passwords against each published hash, and the two
	// published passwords crossed.
	for _, v := range publishedBcryptValid {
		edits := [][]byte{
			[]byte(v.password[:len(v.password)-1]),
			append([]byte(v.password), 'x'),
			append([]byte("x"), v.password...),
			[]byte(v.password[:min(56, len(v.password)-1)]), // at most 56 bytes: the published key-setup limit
			[]byte(v.password[:1]),
			{},
		}
		flip := []byte(v.password)
		flip[0] ^= 0x01
		edits = append(edits, flip)
		for _, p := range edits {
			if bytes.Equal(p, []byte(v.password)) {
				continue
			}
			ran++
			if err := cmp([]byte(v.hash), p); err == nil {
				fail("%s: invalid vector accepted (password edited to %d bytes)", v.name, len(p))
			}
		}
	}
	for i, v := range publishedBcryptValid {
		other := publishedBcryptValid[(i+1)%len(publishedBcryptValid)]
		ran++
		if err := cmp([]byte(v.hash), []byte(other.password)); err == nil {
			fail("%s: password of %s accepted", v.name, other.name)
		}
	}
	for _, h := range publishedBcryptInvalidHashes {
		ran++
		if err := cmp([]byte(h.hash), []byte("anything")); !errors.Is(err, h.want) {
			fail("invalid hash %q: error %v, want %v", h.hash, err, h.want)
		}
	}
	return ran, failures
}

func TestCompareHashAndPasswordPublishedVectors(t *testing.T) {
	ran, failures := checkPublishedBcryptVectors(t, kdfmeter.CompareHashAndPassword)
	t.Logf("published vectors: ran=%d failures=%d", ran, len(failures))
	for _, f := range failures {
		t.Error(f)
	}
}

// TestCompareHashAndPasswordPublishedHashAboveCeiling: the published hash with its
// cost field rewritten to a value above the ceiling is refused by Keyorix before
// key derivation; at the ceiling the policy does not apply (the hash then fails as
// a mismatch, which is the library's verdict).
func TestCompareHashAndPasswordPublishedHashAboveCeiling(t *testing.T) {
	for _, cost := range []int{kdfmeter.MaxCompareCost + 1, 20, bcrypt.MaxCost} {
		hash := withCost(t, []byte(bcryptVecShort.hash), cost)
		if err := kdfmeter.CompareHashAndPassword(hash, []byte(bcryptVecShort.password)); !errors.Is(err, kdfmeter.ErrHashCostTooHigh) {
			t.Errorf("cost %d: err = %v, want ErrHashCostTooHigh", cost, err)
		}
	}
}

// FuzzCompareHashAndPasswordPublishedVectors mutates the password presented with a
// published hash and requires: the published password matches, any other password
// is refused, an over-long one is refused, and nothing panics. Passwords containing
// NUL are skipped (outside the domain, see the file comment). The hash is not
// mutated: a bcrypt hash string has encodings that decode to the same salt, so a
// mutated hash is not a vector with a known verdict.
func FuzzCompareHashAndPasswordPublishedVectors(f *testing.F) {
	for i, v := range publishedBcryptValid {
		f.Add(uint8(i), []byte(v.password))
		f.Add(uint8(i), []byte(v.password[:len(v.password)-1]))
		f.Add(uint8(i), append([]byte(v.password), 0x7f))
		f.Add(uint8(i), []byte{})
	}
	f.Add(uint8(0), bytes.Repeat([]byte("a"), 80))
	f.Fuzz(func(t *testing.T, idx uint8, password []byte) {
		if bytes.IndexByte(password, 0) >= 0 || len(password) > 128 {
			return
		}
		v := publishedBcryptValid[int(idx)%len(publishedBcryptValid)]
		err := kdfmeter.CompareHashAndPassword([]byte(v.hash), password)
		isPublished := bytes.Equal(password, []byte(v.password))
		switch {
		case isPublished && err != nil:
			t.Fatalf("%s: published password refused: %v", v.name, err)
		case !isPublished && err == nil:
			t.Fatalf("%s: invalid vector accepted (%d-byte password)", v.name, len(password))
		}
	})
}
