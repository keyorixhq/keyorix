// Package trust holds the asymmetric (ed25519) verification foundation for Keyorix's
// air-gapped update bundles and offline licenses (ADR-062, Phase 0). It is deliberately
// verify-only: it knows a set of *trusted public keys*, pinned at build time, and never
// holds a private key. Keyorix signs bundles/licenses out-of-band with the matching
// private keys (which never ship); a deployment verifies against the embedded public key
// for the signature's key-id — so trust follows a pinned chain, not a self-described
// signature.
//
// This package has no callers in the running server/CLI paths yet; the bundle/license
// phases (ADR-062 Phases 1–2) build on it.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Purpose scopes a key to one use, so an update-signing key can never validate a license
// (independent blast radii). This is enforced, not just a naming convention: Add refuses to
// register the same raw public key under two different purposes (see Add below) — because an
// ed25519 signature carries no purpose tag of its own, a key shared across purposes would
// otherwise let a signature valid for one purpose (e.g. an update manifest) verify as valid
// for the other (e.g. a license), defeating the independent-blast-radii guarantee entirely.
type Purpose string

const (
	PurposeUpdate  Purpose = "update"
	PurposeLicense Purpose = "license"
)

var (
	// ErrNoKeys means no trusted key is configured for the purpose — a release build
	// embeds them; a plain `go build` has none, so verification fails closed.
	ErrNoKeys = errors.New("trust: no trusted keys configured for purpose")
	// ErrUnknownKey means the signature names a key-id not in the trusted set.
	ErrUnknownKey = errors.New("trust: no trusted key for key-id")
	// ErrBadSignature means the signature did not verify against the trusted key.
	ErrBadSignature = errors.New("trust: signature verification failed")
	// ErrKeyReusedAcrossPurposes means Add was asked to register a public key that is
	// already trusted under a different purpose. Refused: see the Purpose doc comment.
	ErrKeyReusedAcrossPurposes = errors.New("trust: public key is already trusted for a different purpose")
	// ErrKeyExpired means the key named by the signature has a validity end in the
	// embedded key list ("key-id=base64@YYYY-MM-DD") and the verifier's clock is past the
	// end of that day (UTC). The error text names the purpose, key-id and date.
	ErrKeyExpired = errors.New("trust: trusted key is past its validity end")
	// ErrWeakPublicKey means Add was given 32 bytes that are not a usable Ed25519 public
	// key: a small-order point (for example the identity point, under which a fixed
	// signature verifies for every message) or a non-canonical encoding.
	ErrWeakPublicKey = errors.New("trust: not a usable Ed25519 public key")
	// ErrBadKeyID means a key-id outside the release gate's charset: an ASCII letter or digit,
	// then up to 63 more of [A-Za-z0-9._-]. Non-ASCII look-alikes (a Cyrillic "а" in
	// "update-2026") cannot get in.
	ErrBadKeyID = errors.New("trust: bad key-id")
	// ErrDuplicateKeyID means the key-id is already trusted, for this or the other purpose, or
	// looks like one that is (see keyIDSkeleton): "update-2O26" next to "update-2026".
	ErrDuplicateKeyID = errors.New("trust: duplicate or look-alike key-id")
	// ErrDuplicateKey means the public key is already trusted for the same purpose under
	// another key-id. Rotation adds a NEW key; one key under two ids is a mistake.
	ErrDuplicateKey = errors.New("trust: public key is already trusted under another key-id")
)

// keyIDShape is the key-id charset of scripts/release/trust-keys.sh check.
var keyIDShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// keyIDSkeleton folds a key-id to what two look-alike ids have in common: ASCII case folded,
// "o" read as "0", "i" and "l" as "1". scripts/release/trust-keys.sh check folds the same way.
func keyIDSkeleton(id string) string {
	return strings.NewReplacer("o", "0", "i", "1", "l", "1").Replace(strings.ToLower(id))
}

// trustedKey is one registered key. expires is the first instant the key is no longer
// trusted (00:00 UTC on the day after the date named in the key list); zero means the key
// has no validity end.
type trustedKey struct {
	pub     ed25519.PublicKey
	expires time.Time
	// alg is the signature algorithm of pub (AlgEd25519 for every key today). Verification
	// dispatches on it, never on an algorithm named in a signed file (VerifySet).
	alg string
}

// KeyRegistry holds trusted public keys keyed by purpose and key-id.
//
// #G63: mu guards keys. This package has no caller in the current live
// request path (see the package doc above), but Add is an exported mutator
// on a plain map with no synchronization of its own — a future runtime
// key-rotation caller (ADR-062 Phases 1-2 build on this package) racing a
// concurrent Verify/KeyIDs read would be a real, unsynchronized map access,
// not just a theoretical one.
//
// now is the verifier's clock for validity ends; tests in this package replace it. floor is
// the time validity ends are never judged below (RaiseTimeFloor; zero: none).
type KeyRegistry struct {
	mu    sync.RWMutex
	keys  map[Purpose]map[string]trustedKey
	now   func() time.Time
	floor time.Time
}

// NewRegistry returns an empty registry.
func NewRegistry() *KeyRegistry {
	return &KeyRegistry{keys: make(map[Purpose]map[string]trustedKey), now: time.Now}
}

// Add trusts pub for (purpose, keyID). It rejects a key of the wrong size, and — this is the
// enforcement point for the Purpose doc comment's "independent blast radii" guarantee — it
// refuses to register a public key that is already trusted under a DIFFERENT purpose.
//
// Without this check, the purpose scoping is purely a naming/registration convention: an
// ed25519 signature carries no domain/purpose tag of its own, so if the SAME key were ever
// registered under both PurposeUpdate and PurposeLicense (by operator mistake, or a build
// misconfiguration that embeds the same key material for both -X vars), a signature produced
// for one purpose would trivially verify as valid for the other too. Catching the reuse here,
// at registration time, means the mistake fails the whole registry construction (e.g.
// DefaultRegistry() at process startup) instead of silently weakening trust at verify time.
//
// The same key under a second key-id of the same purpose is refused too (ErrDuplicateKey):
// rotation adds a new key. A key-id must have the release gate's shape (ErrBadKeyID) and must
// not equal or look like a key-id already trusted for either purpose (ErrDuplicateKeyID), so
// the registry is as strict as scripts/release/trust-keys.sh check for a build that bypassed
// the gate (a hand `go build -ldflags`, TRUST_*_KEYS in the environment).
//
// Add also refuses 32 bytes that are not a usable public key (ErrWeakPublicKey, see
// checkPublicKey): crypto/ed25519 accepts a small-order key such as the identity point, and
// under that key the signature R = base point, S = 1 verifies for any message.
func (r *KeyRegistry) Add(purpose Purpose, keyID string, pub ed25519.PublicKey) error {
	return r.add(purpose, keyID, pub, time.Time{})
}

// add is Add with a validity end (zero: none); DefaultRegistry passes the one parsed from
// the embedded key list.
func (r *KeyRegistry) add(purpose Purpose, keyID string, pub ed25519.PublicKey, expires time.Time) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("trust: bad public key size %d (want %d)", len(pub), ed25519.PublicKeySize)
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return fmt.Errorf("trust: key-id is required")
	}
	if !keyIDShape.MatchString(keyID) {
		return fmt.Errorf("%w %q (purpose %q): want an ASCII letter or digit, then up to 63 of [A-Za-z0-9._-]", ErrBadKeyID, keyID, purpose)
	}
	if reason := checkPublicKey(pub); reason != "" {
		return fmt.Errorf("%w: key-id %q (purpose %q) is %s", ErrWeakPublicKey, keyID, purpose, reason)
	}
	skeleton := keyIDSkeleton(keyID)
	r.mu.Lock()
	defer r.mu.Unlock()
	// Key reuse first: the same key under the same key-id for the other purpose is a reused key.
	for otherPurpose, ids := range r.keys {
		for otherKeyID, other := range ids {
			if !bytes.Equal(other.pub, pub) {
				continue
			}
			if otherPurpose != purpose {
				return fmt.Errorf("%w: key-id %q (purpose %q) is the same public key already trusted as key-id %q for purpose %q",
					ErrKeyReusedAcrossPurposes, keyID, purpose, otherKeyID, otherPurpose)
			}
			return fmt.Errorf("%w: key-id %q (purpose %q) is the same public key as key-id %q",
				ErrDuplicateKey, keyID, purpose, otherKeyID)
		}
	}
	for otherPurpose, ids := range r.keys {
		for otherKeyID := range ids {
			if keyIDSkeleton(otherKeyID) == skeleton {
				return fmt.Errorf("%w: key-id %q (purpose %q) equals or looks like key-id %q, already trusted for purpose %q",
					ErrDuplicateKeyID, keyID, purpose, otherKeyID, otherPurpose)
			}
		}
	}
	if r.keys[purpose] == nil {
		r.keys[purpose] = make(map[string]trustedKey)
	}
	r.keys[purpose][keyID] = trustedKey{pub: pub, expires: expires, alg: AlgEd25519}
	return nil
}

// smallOrderKeys are the encodings, sign bit cleared, of the eight points P with [8]P =
// identity, including the non-canonical y = p and y = p+1 (the list libsodium refuses).
// Compared with the sign bit masked they cover all 14 encodings of a small-order point,
// among them the two x = 0 points with the sign bit set. weakkey_test.go derives the set
// from the curve and checks this list against it; scripts/release/trust-keys.sh carries the
// same list for the release gate.
var smallOrderKeys = func() [][]byte {
	var out [][]byte
	for _, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0100000000000000000000000000000000000000000000000000000000000000", // identity
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p-1, order 2
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p, order 4
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p+1, identity
	} {
		b, err := hex.DecodeString(h)
		if err != nil {
			panic(err)
		}
		out = append(out, b)
	}
	return out
}()

// checkPublicKey returns why pub (32 bytes) is not a usable Ed25519 public key, or "" if it
// is. It refuses a small-order point under any encoding, and a non-canonical encoding of the
// y coordinate (y >= p = 2^255-19; the decoder in crypto/ed25519 reduces it). A key from
// GenerateKey is never either. It does not check that the bytes decode to a curve point:
// under such a key ed25519.Verify fails for every signature, which is closed.
func checkPublicKey(pub []byte) string {
	masked := bytes.Clone(pub)
	masked[31] &= 0x7f
	for _, k := range smallOrderKeys {
		if bytes.Equal(masked, k) {
			return "a small-order point"
		}
	}
	// Little-endian y >= 2^255-19: the low byte ed..ff, then 30 bytes ff, then 7f.
	if masked[0] < 0xed || masked[31] != 0x7f {
		return ""
	}
	for _, b := range masked[1:31] {
		if b != 0xff {
			return ""
		}
	}
	return "a non-canonical point encoding (y >= p)"
}

// RaiseTimeFloor makes Verify judge validity ends at floor whenever the verifier's clock reads
// earlier (LICENSE-TAILS-1): the floor a licence is judged at, licenseverify.BuildTimeFloor of
// the running binary, raised by the caller to anything later it trusts as much (the signed
// release date of the last verified update bundle). Setting the clock back below it never
// brings an expired key back, and a key in date at the floor stays trusted whatever earlier
// time the clock reads. The floor only rises: a floor earlier than the one already set
// changes nothing. Safe for concurrent use.
func (r *KeyRegistry) RaiseTimeFloor(floor time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if floor.After(r.floor) {
		r.floor = floor.UTC()
	}
}

// Verify checks that sig is a valid ed25519 signature over message by the trusted key
// for (purpose, keyID). It fails closed: an unconfigured purpose, an unknown key-id, a key
// past its validity end (by the verifier's clock, UTC, never earlier than the time floor), or
// a bad signature all return an error.
func (r *KeyRegistry) Verify(purpose Purpose, keyID string, message, sig []byte) error {
	return r.verifyAlg(purpose, keyID, AlgEd25519, message, sig, time.Time{})
}

// verifyAlg is Verify for a signature that names alg. alg must be the algorithm of the
// trusted key (ErrAlgorithmMismatch otherwise); the check that runs is chosen by the key.
// Validity ends are judged no earlier than at (zero: no such bound), as for the floor.
func (r *KeyRegistry) verifyAlg(purpose Purpose, keyID, alg string, message, sig []byte, at time.Time) error {
	r.mu.RLock()
	key, ok := r.keys[purpose][keyID]
	noKeysForPurpose := len(r.keys[purpose]) == 0
	floor, atSet := r.floor, false
	r.mu.RUnlock()
	if at.After(floor) {
		floor, atSet = at.UTC(), true
	}
	if noKeysForPurpose {
		return fmt.Errorf("%w (%s)", ErrNoKeys, purpose)
	}
	if !ok {
		return fmt.Errorf("%w (%s/%s)", ErrUnknownKey, purpose, keyID)
	}
	if now := r.now().UTC(); !key.expires.IsZero() && !maxTime(now, floor).Before(key.expires) {
		atFloor := ""
		if now.Before(floor) {
			judgedAt := "the time floor " + floor.Format(time.RFC3339)
			if atSet {
				judgedAt = floor.Format(time.RFC3339) + ", the time the signed content is judged at"
			}
			atFloor = fmt.Sprintf(" (judged at %s: this host's clock reads earlier, it may have been set back)", judgedAt)
		}
		return fmt.Errorf("%w: key-id %q (%s) was trusted until the end of %s UTC%s",
			ErrKeyExpired, keyID, purpose, key.expires.AddDate(0, 0, -1).Format(validUntilLayout), atFloor)
	}
	if alg != key.alg {
		return fmt.Errorf("%w: the signature names %q, key-id %q (%s) is an %s key", ErrAlgorithmMismatch, alg, keyID, purpose, key.alg)
	}
	switch key.alg {
	case AlgEd25519:
		if !ed25519.Verify(key.pub, message, sig) {
			return ErrBadSignature
		}
		return nil
	default:
		return fmt.Errorf("%w: key-id %q (%s) has algorithm %q", ErrUnknownAlgorithm, keyID, purpose, key.alg)
	}
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// KeyIDs lists the trusted key-ids for a purpose, sorted (for logging/diagnostics).
func (r *KeyRegistry) KeyIDs(purpose Purpose) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.keys[purpose]))
	for id := range r.keys[purpose] {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// GenerateKey mints a fresh ed25519 keypair (used by `keyorix trust keygen`). The private
// key is the signing secret — it must be stored offline and never shipped.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePublicKeyBase64 renders a public key as standard base64 — the form embedded at
// build time (see keys.go) and printed by keygen.
func EncodePublicKeyBase64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// validUntilLayout is the date after "@" in a key spec entry.
const validUntilLayout = "2006-01-02"

var validUntilShape = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// parseKeySpec parses a comma-separated "keyID=base64pub[@YYYY-MM-DD]" spec (the build-time
// embedding format) into a key-id → key map. The optional "@YYYY-MM-DD" is the key's last
// valid day (UTC): Verify refuses the key from 00:00 UTC on the next day. An entry without
// it never expires. An empty spec yields an empty map (no trust).
//
// It is as strict as scripts/release/trust-keys.sh check about the text: blanks are allowed
// only around an entry, and the base64 must be the canonical standard encoding of 32 bytes
// (padded, zero padding bits), so one key has one spelling. The key-id's shape is checked by
// the registry (add).
func parseKeySpec(spec string) (map[string]trustedKey, error) {
	out := make(map[string]trustedKey)
	for part := range strings.SplitSeq(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		keyID, rest, ok := strings.Cut(part, "=")
		if !ok || keyID == "" {
			return nil, fmt.Errorf("trust: bad key spec %q (want keyID=base64 or keyID=base64@YYYY-MM-DD)", part)
		}
		if _, dup := out[keyID]; dup {
			return nil, fmt.Errorf("trust: duplicate key-id %q in spec", keyID)
		}
		b64, until, dated := strings.Cut(rest, "@")
		var expires time.Time
		if dated {
			day, err := time.Parse(validUntilLayout, until)
			if err != nil || !validUntilShape.MatchString(until) {
				return nil, fmt.Errorf("trust: key %q: bad validity end %q (want @YYYY-MM-DD, a calendar date)", keyID, until)
			}
			expires = day.AddDate(0, 0, 1)
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("trust: key %q: decode: %w", keyID, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trust: key %q: bad size %d", keyID, len(raw))
		}
		// Strict refuses non-zero padding bits but, like every decoder here, skips CR and LF:
		// only a round trip proves the text is the one spelling of these 32 bytes.
		if base64.StdEncoding.EncodeToString(raw) != b64 {
			return nil, fmt.Errorf("trust: key %q: not the canonical base64 of a 32-byte key", keyID)
		}
		out[keyID] = trustedKey{pub: ed25519.PublicKey(raw), expires: expires, alg: AlgEd25519}
	}
	return out, nil
}
