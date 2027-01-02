package trust

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AlgEd25519 is the only signature algorithm this binary implements. A signature set names
// the algorithm of every signature; the trusted key it names must be of the same algorithm.
const AlgEd25519 = "ed25519"

// SignatureSetFormat is the one signature-set format this binary reads and writes.
const SignatureSetFormat = 1

// MaxSignatures caps the signatures in one set. Two cover a key rotation overlap or a second
// algorithm next to Ed25519; four leave room without letting a file ask for unbounded work.
const MaxSignatures = 4

// knownAlgs is the set of algorithm names this binary implements. A signature naming any
// other algorithm refuses the whole set (ErrUnknownAlgorithm); it is never skipped.
var knownAlgs = map[string]bool{AlgEd25519: true}

var (
	// ErrBadSignatureSet means the signature set is not well formed: not strict JSON, an
	// unknown or repeated field, an unsupported format, no signatures, more than
	// MaxSignatures, an empty field, a bad base64 signature, or a key-id named twice.
	ErrBadSignatureSet = errors.New("trust: malformed signature set")
	// ErrUnknownAlgorithm means a signature names an algorithm this binary does not
	// implement. The whole set is refused, even when another signature would verify.
	ErrUnknownAlgorithm = errors.New("trust: signature algorithm not supported by this binary")
	// ErrAlgorithmMismatch means a signature names an algorithm other than the one of the
	// trusted key it names. The value in the file never selects the check.
	ErrAlgorithmMismatch = errors.New("trust: signature algorithm does not match the trusted key")
)

// Signature is one signature in a set: the algorithm, the key-id of the signing key and the
// signature bytes (standard base64 with padding).
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// SignatureSet is the signature part of a signed Keyorix payload (bundle manifest.sig, the
// second half of a licence token). The signatures cover the exact payload bytes.
type SignatureSet struct {
	Format     int         `json:"format"`
	Signatures []Signature `json:"signatures"`
}

// NewEd25519Signature returns the set entry for an Ed25519 signature by keyID.
func NewEd25519Signature(keyID string, sig []byte) Signature {
	return Signature{Alg: AlgEd25519, KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}
}

// MarshalSignatureSet renders sigs as a format-1 signature set. Maintainer-side.
func MarshalSignatureSet(sigs ...Signature) ([]byte, error) {
	return json.Marshal(&SignatureSet{Format: SignatureSetFormat, Signatures: sigs})
}

// ParseSignatureSet decodes a signature set strictly: unknown and repeated fields, trailing
// data, an unsupported format, an empty or oversized list, an empty field, a non-canonical
// base64 signature and a key-id named twice are all ErrBadSignatureSet. Algorithms are not
// judged here (VerifySet does that).
func ParseSignatureSet(b []byte) (*SignatureSet, error) {
	var set SignatureSet
	if err := json.Unmarshal(b, &set, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadSignatureSet, err)
	}
	if set.Format != SignatureSetFormat {
		return nil, fmt.Errorf("%w: format %d is not supported by this binary (it reads format %d)", ErrBadSignatureSet, set.Format, SignatureSetFormat)
	}
	if n := len(set.Signatures); n == 0 || n > MaxSignatures {
		return nil, fmt.Errorf("%w: %d signatures (want 1 to %d)", ErrBadSignatureSet, n, MaxSignatures)
	}
	seen := make(map[string]bool, len(set.Signatures))
	for i, s := range set.Signatures {
		if strings.TrimSpace(s.Alg) == "" || strings.TrimSpace(s.KeyID) == "" || s.Sig == "" {
			return nil, fmt.Errorf("%w: signature %d: alg, key_id and sig are required", ErrBadSignatureSet, i+1)
		}
		if _, err := base64.StdEncoding.Strict().DecodeString(s.Sig); err != nil {
			return nil, fmt.Errorf("%w: signature %d: sig: %w", ErrBadSignatureSet, i+1, err)
		}
		if seen[s.KeyID] {
			return nil, fmt.Errorf("%w: key-id %q signs twice", ErrBadSignatureSet, s.KeyID)
		}
		seen[s.KeyID] = true
	}
	return &set, nil
}

// VerifySet checks set over message for purpose and returns the key-id of the first
// signature that verified. The rules, in order:
//
//   - A signature naming an algorithm this binary does not implement refuses the whole set
//     (ErrUnknownAlgorithm), whatever the other signatures say. It is never skipped.
//   - A signature by a key this binary trusts must name that key's algorithm
//     (ErrAlgorithmMismatch) and must verify (ErrBadSignature); either failure refuses the
//     whole set, so a bad signature is never outvoted by a good one.
//   - A signature by a key-id this binary does not trust, or by a trusted key past its
//     validity end, counts for nothing (a rotation overlap signs with the old and new key).
//   - At least one signature must verify; otherwise the first refusal is returned
//     (ErrNoKeys, ErrUnknownKey or ErrKeyExpired).
func (r *KeyRegistry) VerifySet(purpose Purpose, message []byte, set *SignatureSet) (string, error) {
	return r.VerifySetAt(purpose, message, set, time.Time{})
}

// VerifySetAt is VerifySet with every key's validity end judged no earlier than at, on top of
// the registry's clock and time floor (zero at: VerifySet). A caller that judges what the
// signature vouches for at a later time than the host clock (the licence gate, at its clock
// mark or time floor) passes that time, so a key is never trusted at an earlier time than the
// licence it signed is judged at (SECREVIEW-TAILS-JAN01-1). It can only bring an expiry closer.
func (r *KeyRegistry) VerifySetAt(purpose Purpose, message []byte, set *SignatureSet, at time.Time) (string, error) {
	if set == nil || len(set.Signatures) == 0 {
		return "", fmt.Errorf("%w: no signatures", ErrBadSignatureSet)
	}
	for i, s := range set.Signatures {
		if !knownAlgs[s.Alg] {
			return "", fmt.Errorf("%w: signature %d (key-id %q) uses %q; this binary implements %s",
				ErrUnknownAlgorithm, i+1, s.KeyID, s.Alg, AlgEd25519)
		}
	}
	var verified string
	var firstSkip error
	for i, s := range set.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil {
			return "", fmt.Errorf("%w: signature %d: sig: %w", ErrBadSignatureSet, i+1, err)
		}
		err = r.verifyAlg(purpose, s.KeyID, s.Alg, message, sig, at)
		switch {
		case err == nil:
			if verified == "" {
				verified = s.KeyID
			}
		case errors.Is(err, ErrNoKeys), errors.Is(err, ErrUnknownKey), errors.Is(err, ErrKeyExpired):
			if firstSkip == nil {
				firstSkip = err
			}
		default:
			return "", fmt.Errorf("signature %d (key-id %q): %w", i+1, s.KeyID, err)
		}
	}
	if verified == "" {
		return "", firstSkip
	}
	return verified, nil
}
