package csrfguard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// TokenVersion prefixes every session-bound token ("v1.<key id>.<mac>"). A
// value without it (the random double-submit value issued before the session
// binding) never verifies.
const TokenVersion = "v1"

// macLabel domain-separates this HMAC from any other use of the key.
const macLabel = "keyorix-csrf-session-binding-v1\x00"

// MaxKeys bounds the ring: the current key plus the one it replaced, so tokens
// minted just before a rotation keep verifying until the browser's next request
// refreshes its cookie.
const MaxKeys = 2

const (
	keyLen   = 32
	keyIDLen = 4 // bytes; 8 hex characters on the wire
)

type key struct {
	id  string
	key []byte
}

// Keyring holds the HMAC keys that bind a CSRF token to a session. keys[0]
// mints new tokens; every key in the ring verifies. Where the ring is stored
// is server/middleware's business (csrf_keyring.go); this package only does
// the crypto and the encoding.
type Keyring struct {
	keys []key
}

type keyringDoc struct {
	Keys []keyDoc `json:"keys"`
}

type keyDoc struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// NewKeyring returns a ring with a new random current key followed by the keys
// of prev (nil for none), trimmed to MaxKeys.
func NewKeyring(prev *Keyring) (*Keyring, error) {
	var old []key
	if prev != nil {
		old = prev.keys
	}
	k := key{key: make([]byte, keyLen)}
	id := make([]byte, keyIDLen)
	for {
		if _, err := rand.Read(k.key); err != nil {
			return nil, fmt.Errorf("generate CSRF key: %w", err)
		}
		if _, err := rand.Read(id); err != nil {
			return nil, fmt.Errorf("generate CSRF key id: %w", err)
		}
		k.id = hex.EncodeToString(id)
		if !keyIDTaken(old, k.id) {
			break
		}
	}
	keys := append([]key{k}, old...)
	if len(keys) > MaxKeys {
		keys = keys[:MaxKeys]
	}
	return &Keyring{keys: keys}, nil
}

func keyIDTaken(keys []key, id string) bool {
	for _, k := range keys {
		if k.id == id {
			return true
		}
	}
	return false
}

// Len returns the number of keys in the ring.
func (kr *Keyring) Len() int { return len(kr.keys) }

// CurrentKeyID returns the public id of the key that mints new tokens.
func (kr *Keyring) CurrentKeyID() string { return kr.keys[0].id }

// Encode returns the ring in its stored form.
func (kr *Keyring) Encode() string {
	doc := keyringDoc{Keys: make([]keyDoc, 0, len(kr.keys))}
	for _, k := range kr.keys {
		doc.Keys = append(doc.Keys, keyDoc{ID: k.id, Key: base64.StdEncoding.EncodeToString(k.key)})
	}
	b, _ := json.Marshal(doc) // a struct of strings always marshals
	return string(b)
}

// ParseKeyring decodes a stored ring. Error texts name the field, never the
// key material.
func ParseKeyring(raw string) (*Keyring, error) {
	var doc keyringDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, errors.New("CSRF key ring: stored row is not valid JSON")
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > MaxKeys {
		return nil, fmt.Errorf("CSRF key ring: stored row holds %d keys, want 1 to %d", len(doc.Keys), MaxKeys)
	}
	kr := &Keyring{}
	for i, d := range doc.Keys {
		id, err := hex.DecodeString(d.ID)
		if err != nil || len(id) != keyIDLen || d.ID != strings.ToLower(d.ID) {
			return nil, fmt.Errorf("CSRF key ring: key %d has a malformed id", i)
		}
		k, err := base64.StdEncoding.DecodeString(d.Key)
		if err != nil || len(k) != keyLen {
			return nil, fmt.Errorf("CSRF key ring: key %d is not %d bytes of base64", i, keyLen)
		}
		if keyIDTaken(kr.keys, d.ID) {
			return nil, fmt.Errorf("CSRF key ring: key %d repeats an id", i)
		}
		kr.keys = append(kr.keys, key{id: d.ID, key: k})
	}
	return kr, nil
}

func (k key) mac(session string) string {
	m := hmac.New(sha256.New, k.key)
	_, _ = m.Write([]byte(macLabel))
	_, _ = m.Write([]byte(session))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Token returns the CSRF token bound to session under the current key.
func (kr *Keyring) Token(session string) string {
	k := kr.keys[0]
	return TokenVersion + "." + k.id + "." + k.mac(session)
}

// Verify reports whether token is session's bound token under a key of the
// ring, and whether that key is the current one. The MAC comparison is
// constant-time; the key id is public.
func (kr *Keyring) Verify(session, token string) (ok, current bool) {
	version, rest, found := strings.Cut(token, ".")
	if !found || version != TokenVersion {
		return false, false
	}
	id, mac, found := strings.Cut(rest, ".")
	if !found {
		return false, false
	}
	for i, k := range kr.keys {
		if k.id == id {
			return subtle.ConstantTimeCompare([]byte(mac), []byte(k.mac(session))) == 1, i == 0
		}
	}
	return false, false
}
