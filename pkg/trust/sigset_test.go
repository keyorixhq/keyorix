package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseSignatureSet_IsStrict: every input below differs from a well-formed set in one
// way and is refused as ErrBadSignatureSet.
func TestParseSignatureSet_IsStrict(t *testing.T) {
	sig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	entry := `{"alg":"ed25519","key_id":"k1","sig":"` + sig + `"}`
	entry2 := `{"alg":"ed25519","key_id":"k2","sig":"` + sig + `"}`
	valid := `{"format":1,"signatures":[` + entry + `]}`

	set, err := ParseSignatureSet([]byte(valid))
	require.NoError(t, err)
	require.Len(t, set.Signatures, 1)
	assert.Equal(t, Signature{Alg: AlgEd25519, KeyID: "k1", Sig: sig}, set.Signatures[0])

	five := strings.Repeat(entry2+",", MaxSignatures)
	cases := map[string]string{
		"format 2":                strings.Replace(valid, `"format":1`, `"format":2`, 1),
		"format 0":                strings.Replace(valid, `"format":1`, `"format":0`, 1),
		"no format":               strings.Replace(valid, `"format":1,`, ``, 1),
		"format as string":        strings.Replace(valid, `"format":1`, `"format":"1"`, 1),
		"repeated format":         strings.Replace(valid, `"format":1`, `"format":1,"format":1`, 1),
		"unknown field":           strings.Replace(valid, `"format":1`, `"format":1,"policy":"any"`, 1),
		"unknown entry field":     strings.Replace(valid, `"alg":"ed25519"`, `"alg":"ed25519","optional":true`, 1),
		"repeated entry field":    strings.Replace(valid, `"alg":"ed25519"`, `"alg":"ed25519","alg":"ed25519"`, 1),
		"case-folded name":        strings.Replace(valid, `"signatures"`, `"Signatures"`, 1),
		"trailing data":           valid + `{}`,
		"no signatures":           `{"format":1,"signatures":[]}`,
		"null signatures":         `{"format":1,"signatures":null}`,
		"more than MaxSignatures": `{"format":1,"signatures":[` + five + entry + `]}`,
		"empty alg":               strings.Replace(valid, `"alg":"ed25519"`, `"alg":""`, 1),
		"empty key_id":            strings.Replace(valid, `"key_id":"k1"`, `"key_id":" "`, 1),
		"empty sig":               strings.Replace(valid, sig, ``, 1),
		"unpadded base64":         strings.Replace(valid, sig, strings.TrimRight(sig, "="), 1),
		"base64url":               strings.Replace(valid, sig, base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, ed25519.SignatureSize)), 1),
		"key-id twice":            `{"format":1,"signatures":[` + entry + `,` + entry + `]}`,
		"bare signature":          string(make([]byte, ed25519.SignatureSize)),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, valid, in)
			_, err := ParseSignatureSet([]byte(in))
			require.ErrorIs(t, err, ErrBadSignatureSet)
		})
	}
}

// plantAlg makes name a known algorithm for the duration of the test, standing in for a
// second implemented algorithm (no such algorithm exists in this binary yet).
func plantAlg(t *testing.T, name string) {
	t.Helper()
	knownAlgs[name] = true
	t.Cleanup(func() { delete(knownAlgs, name) })
}

// TestVerifySet_AlgorithmComesFromTheKey: the algorithm a signature names must equal the
// algorithm of the trusted key it names. A value in the file never selects the check, so a
// signature naming another implemented algorithm for an Ed25519 key is refused, and a key of
// an algorithm this binary cannot check never verifies.
func TestVerifySet_AlgorithmComesFromTheKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := NewRegistry()
	require.NoError(t, reg.Add(PurposeUpdate, "k1", pub))
	msg := []byte("payload")
	good := NewEd25519Signature("k1", ed25519.Sign(priv, msg))

	plantAlg(t, "test-weak")
	renamed := good
	renamed.Alg = "test-weak"
	_, err = reg.VerifySet(PurposeUpdate, msg, &SignatureSet{Format: 1, Signatures: []Signature{renamed}})
	require.ErrorIs(t, err, ErrAlgorithmMismatch, "a valid Ed25519 signature labelled with another algorithm")

	// The same refusal stands next to a valid signature: a mismatch is never outvoted.
	pub2, priv2, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.NoError(t, reg.Add(PurposeUpdate, "k2", pub2))
	other := NewEd25519Signature("k2", ed25519.Sign(priv2, msg))
	_, err = reg.VerifySet(PurposeUpdate, msg, &SignatureSet{Format: 1, Signatures: []Signature{other, renamed}})
	require.ErrorIs(t, err, ErrAlgorithmMismatch)

	// A key whose algorithm this binary lists but has no check for never verifies.
	reg.keys[PurposeUpdate]["k3"] = trustedKey{pub: pub, alg: "test-weak"}
	_, err = reg.VerifySet(PurposeUpdate, msg, &SignatureSet{Format: 1, Signatures: []Signature{{Alg: "test-weak", KeyID: "k3", Sig: good.Sig}}})
	require.ErrorIs(t, err, ErrUnknownAlgorithm)

	keyID, err := reg.VerifySet(PurposeUpdate, msg, &SignatureSet{Format: 1, Signatures: []Signature{good}})
	require.NoError(t, err)
	assert.Equal(t, "k1", keyID)
}

// TestVerifySet_OneOfTwoSignatures pins the verdict for every pairing of a valid
// signature with a second one.
func TestVerifySet_OneOfTwoSignatures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	_, stranger, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	reg := NewRegistry()
	require.NoError(t, reg.Add(PurposeLicense, "cur", pub))
	require.NoError(t, reg.AddValidUntil(PurposeLicense, "old", oldPub, time.Now().AddDate(0, 0, -10)))
	pub2, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.NoError(t, reg.Add(PurposeLicense, "cur2", pub2))
	msg := []byte("payload")
	good := NewEd25519Signature("cur", ed25519.Sign(priv, msg))
	set := func(s ...Signature) *SignatureSet { return &SignatureSet{Format: 1, Signatures: s} }

	cases := []struct {
		name    string
		second  Signature
		wantErr error
	}{
		{"untrusted key-id is skipped", NewEd25519Signature("gone", ed25519.Sign(stranger, msg)), nil},
		{"expired trusted key is skipped", NewEd25519Signature("old", ed25519.Sign(oldPriv, msg)), nil},
		{"unknown algorithm refuses", Signature{Alg: "ml-dsa-65", KeyID: "pq", Sig: good.Sig}, ErrUnknownAlgorithm},
		{"bad signature by a trusted key refuses", NewEd25519Signature("cur2", ed25519.Sign(stranger, msg)), ErrBadSignature},
	}
	for _, tc := range cases {
		for _, order := range []string{"valid first", "valid second"} {
			t.Run(tc.name+"/"+order, func(t *testing.T) {
				s := set(good, tc.second)
				if order == "valid second" {
					s = set(tc.second, good)
				}
				keyID, err := reg.VerifySet(PurposeLicense, msg, s)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "cur", keyID)
			})
		}
	}

	_, err = reg.VerifySet(PurposeLicense, msg, set(NewEd25519Signature("old", ed25519.Sign(oldPriv, msg))))
	require.ErrorIs(t, err, ErrKeyExpired, "a set with only an expired key's signature")
	_, err = reg.VerifySet(PurposeUpdate, msg, set(good))
	require.ErrorIs(t, err, ErrNoKeys, "no keys for the purpose")
	_, err = reg.VerifySet(PurposeLicense, msg, set())
	require.ErrorIs(t, err, ErrBadSignatureSet)
}
