package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Fingerprint is THE fingerprint of a trusted public key: the SHA-256 of the raw 32-byte
// Ed25519 public key (not of its base64 text, not of a PEM or DER wrapping), written as 64
// lowercase hex digits. It equals `printf '%s' <base64> | base64 -d | shasum -a 256`, so a key
// line, a key file and a built binary can be compared with standard tools. `keyorix trust
// keygen`, `keyorix trust list` and docs/operations/trust-key-custody.md use this definition.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// FingerprintShort is the paper form of Fingerprint: its first 32 hex digits (128 bits) in
// eight groups of four, separated by one blank ("1a2b 3c4d ..."). It is a prefix of the full
// form, so a reader compares the two left to right.
func FingerprintShort(pub ed25519.PublicKey) string {
	full := Fingerprint(pub)
	groups := make([]string, 0, 8)
	for i := 0; i < 32; i += 4 {
		groups = append(groups, full[i:i+4])
	}
	return strings.Join(groups, " ")
}

// CheckKeyID returns an error wrapping ErrBadKeyID if id is not a key-id the release gate and
// the registry accept (keyIDShape).
func CheckKeyID(id string) error {
	if !keyIDShape.MatchString(id) {
		return fmt.Errorf("%w %q: want an ASCII letter or digit, then up to 63 of [A-Za-z0-9._-]", ErrBadKeyID, id)
	}
	return nil
}

// ParseValidUntil parses a validity end as written after "@" in a key line (YYYY-MM-DD, a
// zero-padded calendar date) and returns that day at 00:00 UTC.
func ParseValidUntil(s string) (time.Time, error) {
	day, err := time.Parse(validUntilLayout, s)
	if err != nil || !validUntilShape.MatchString(s) {
		return time.Time{}, fmt.Errorf("trust: bad validity end %q (want YYYY-MM-DD, a calendar date)", s)
	}
	return day, nil
}

// KeyInfo describes one trusted public key.
type KeyInfo struct {
	Purpose   Purpose
	KeyID     string
	PublicKey ed25519.PublicKey
	// ValidUntil is the last day (00:00 UTC) the key is trusted; zero means no validity end.
	ValidUntil time.Time
	// Line is the source line number in a key file (ParseKeyFile); 0 for an embedded key.
	Line int
}

// Expired reports whether a verifier with clock now refuses the key (Verify's rule: from
// 00:00 UTC on the day after ValidUntil).
func (k KeyInfo) Expired(now time.Time) bool {
	return !k.ValidUntil.IsZero() && !now.UTC().Before(k.ValidUntil.AddDate(0, 0, 1))
}

// SpecLine is the key line for deploy/trust/<purpose>.pub: "<key-id>=<base64>[@YYYY-MM-DD]".
func (k KeyInfo) SpecLine() string {
	s := k.KeyID + "=" + EncodePublicKeyBase64(k.PublicKey)
	if !k.ValidUntil.IsZero() {
		s += "@" + k.ValidUntil.Format(validUntilLayout)
	}
	return s
}

// Keys lists the registry's keys for purpose, sorted by key-id.
func (r *KeyRegistry) Keys(purpose Purpose) []KeyInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]KeyInfo, 0, len(r.keys[purpose]))
	for id, k := range r.keys[purpose] {
		ki := KeyInfo{Purpose: purpose, KeyID: id, PublicKey: bytes.Clone(k.pub)}
		if !k.expires.IsZero() {
			ki.ValidUntil = k.expires.AddDate(0, 0, -1)
		}
		out = append(out, ki)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out
}

// ParseKeyFile reads a deploy/trust key file (update.pub or license.pub) for purpose and
// judges it as a binary built from it would: "#" starts a comment, blank lines are skipped,
// every other line is one "<key-id>=<base64>[@YYYY-MM-DD]" entry, parsed by parseKeySpec and
// added to a fresh registry (key-id shape, look-alike or repeated key-ids, one key under two
// key-ids, unusable keys). The first refused line fails the whole file, named by its number.
// Like the binary, it accepts a line without a validity end and one whose end is past; the
// release gate refuses both (decision D1), and showing them is the point of `keyorix trust
// list`. TestParseKeyFile_SameVerdictAsTheBinary runs testdata/keyfile-cases.tsv through it.
func ParseKeyFile(purpose Purpose, data []byte) ([]KeyInfo, error) {
	var out []KeyInfo
	r := NewRegistry()
	for i, raw := range strings.Split(string(data), "\n") {
		n := i + 1
		line, _, _ := strings.Cut(raw, "#")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.Contains(line, ",") {
			return nil, fmt.Errorf("line %d: a comma: one key per line", n)
		}
		parsed, err := parseKeySpec(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		for id, k := range parsed {
			if err := r.add(purpose, id, k.pub, k.expires); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			ki := KeyInfo{Purpose: purpose, KeyID: id, PublicKey: k.pub, Line: n}
			if !k.expires.IsZero() {
				ki.ValidUntil = k.expires.AddDate(0, 0, -1)
			}
			out = append(out, ki)
		}
	}
	return out, nil
}
