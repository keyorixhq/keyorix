package kdfmeter_test

import (
	"errors"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/keyorixhq/keyorix/internal/kdfmeter"
)

// Planted defects for the published-vector oracle in bcrypt_published_vectors_test.go:
// each wraps kdfmeter.CompareHashAndPassword and loosens exactly one rule. The oracle
// must fail on every one; the control must stay green. Production code is not edited.

// plantedBcryptKeyLimit56 compares only the first 56 bytes of the password.
func plantedBcryptKeyLimit56(hash, password []byte) error {
	if len(password) > 56 {
		password = password[:56]
	}
	return kdfmeter.CompareHashAndPassword(hash, password)
}

// plantedBcryptFirstByteOnly accepts any password that starts like the real one,
// which is what a verifier that stopped at the first byte would do.
func plantedBcryptFirstByteOnly(hash, password []byte) error {
	for _, v := range publishedBcryptValid {
		if string(hash) == v.hash && len(password) > 0 && len(v.password) > 0 && password[0] == v.password[0] {
			return nil
		}
	}
	return kdfmeter.CompareHashAndPassword(hash, password)
}

// plantedBcryptNoErrorOnBadHash treats a hash the library refused as a match.
func plantedBcryptNoErrorOnBadHash(hash, password []byte) error {
	err := kdfmeter.CompareHashAndPassword(hash, password)
	if err != nil && !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return nil
	}
	return err
}

func TestPublishedBcryptVectorsCatchPlantedDefects(t *testing.T) {
	cases := []struct {
		name   string
		cmp    bcryptCompare
		expect bool
	}{
		{"control/kdfmeter-compare", kdfmeter.CompareHashAndPassword, false},
		{"planted/key-limit-56", plantedBcryptKeyLimit56, true},
		{"planted/first-byte-only", plantedBcryptFirstByteOnly, true},
		{"planted/bad-hash-is-match", plantedBcryptNoErrorOnBadHash, true},
	}
	for _, c := range cases {
		ran, failures := checkPublishedBcryptVectors(t, c.cmp)
		t.Logf("%s: ran=%d failures=%d", c.name, ran, len(failures))
		for i, f := range failures {
			if i == 2 {
				break
			}
			t.Logf("  caught: %s", f)
		}
		if c.expect && len(failures) == 0 {
			t.Errorf("%s: published-vector oracle did not catch the planted defect", c.name)
		}
		if !c.expect && len(failures) != 0 {
			t.Errorf("%s: control not green: %s", c.name, failures[0])
		}
	}
}
