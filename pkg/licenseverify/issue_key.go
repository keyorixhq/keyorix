package licenseverify

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/pkg/trust"
)

// Errors of the key-validity-end rule (decision D1 (a), rule 1): no licence outlives its key.
var (
	// ErrNotAfterPastKeyEnd: not_after is at or after the instant binaries refuse the signing key.
	ErrNotAfterPastKeyEnd = errors.New("license: not_after is later than the validity end of its signing key")
	// ErrKeyPastEnd: the signing key is already refused by binaries at the time of issuance.
	ErrKeyPastEnd = errors.New("license: the signing key is already past its validity end")
	// ErrKeyNoEnd: the key line carries no validity end, so there is nothing to check a licence against.
	ErrKeyNoEnd = errors.New("license: the signing key has no validity end")
	// ErrIssueKey: the key the licence is signed with could not be learned from its key line.
	ErrIssueKey = errors.New("license: cannot learn the signing key's validity end")
)

const dayLayout = "2006-01-02"

// LookupIssueKey finds the signing key named keyID in the text of a key file (deploy/trust/license.pub,
// or one key line) and returns it with its validity end. It reads the file as a binary built from it
// would (trust.ParseKeyFile), and refuses, naming the reason: a file that does not parse (with its
// line number), one with no keys, a key-id that is not in it, and a line with no validity end. When
// confirmValidUntil is not empty it must be a date equal to the line's: a mismatch is refused, and it
// never replaces the line. Every refusal wraps ErrIssueKey and returns the zero KeyInfo.
func LookupIssueKey(keyFile []byte, keyID, confirmValidUntil string) (trust.KeyInfo, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return trust.KeyInfo{}, fmt.Errorf("%w: no key-id given", ErrIssueKey)
	}
	keys, err := trust.ParseKeyFile(trust.PurposeLicense, keyFile)
	if err != nil {
		return trust.KeyInfo{}, fmt.Errorf("%w: the key file does not parse: %w", ErrIssueKey, err)
	}
	if len(keys) == 0 {
		return trust.KeyInfo{}, fmt.Errorf("%w: the key file has no keys", ErrIssueKey)
	}
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.KeyID == keyID {
			return checkLine(k, confirmValidUntil)
		}
		ids = append(ids, k.KeyID)
	}
	return trust.KeyInfo{}, fmt.Errorf("%w: key-id %q is not in the key file (it has: %s)", ErrIssueKey, keyID, strings.Join(ids, ", "))
}

func checkLine(k trust.KeyInfo, confirm string) (trust.KeyInfo, error) {
	if k.ValidUntil.IsZero() {
		return trust.KeyInfo{}, fmt.Errorf("%w: %w: line %d of the key file has no @YYYY-MM-DD validity end for key-id %q (the release gate refuses such a line too)",
			ErrIssueKey, ErrKeyNoEnd, k.Line, k.KeyID)
	}
	if confirm = strings.TrimSpace(confirm); confirm != "" {
		want, err := trust.ParseValidUntil(confirm)
		if err != nil {
			return trust.KeyInfo{}, fmt.Errorf("%w: --key-valid-until: %w", ErrIssueKey, err)
		}
		if !want.Equal(k.ValidUntil) {
			return trust.KeyInfo{}, fmt.Errorf("%w: --key-valid-until %s differs from the key file, which ends key-id %q on %s (line %d)",
				ErrIssueKey, confirm, k.KeyID, k.ValidUntil.Format(dayLayout), k.Line)
		}
	}
	return k, nil
}

// CheckIssuePolicyForKey is CheckIssuePolicy plus the key rule: a licence must end while its signing
// key is still trusted. A binary refuses the key from 00:00 UTC on the day after key.ValidUntil
// (trust.KeyInfo.Expired) and a licence grants AT its not_after, so not_after must lie strictly before
// that instant: the last whole second of the end day is accepted, 00:00:00 UTC of the next day is not.
// Instants are compared, so the zone of not_after does not matter; messages name it in UTC. A featureless
// licence is checked like any other. It also refuses a key that is already past its end at now, a key
// with no end, and a licence that names another key-id than key. Grace is not added: it only applies
// after not_after, and a refused key ends it too.
func CheckIssuePolicyForKey(lic License, key trust.KeyInfo, now time.Time) error {
	if err := CheckIssuePolicy(lic); err != nil {
		return err
	}
	if lic.NotAfter.IsZero() {
		return fmt.Errorf("license: not_after is required")
	}
	if id := strings.TrimSpace(lic.KeyID); id == "" || id != key.KeyID {
		return fmt.Errorf("license: the licence names key-id %q but the key checked against is %q", id, key.KeyID)
	}
	if key.ValidUntil.IsZero() {
		return fmt.Errorf("%w: key-id %q has no @YYYY-MM-DD on its key line", ErrKeyNoEnd, key.KeyID)
	}
	end := key.ValidUntil.Format(dayLayout)
	cut := key.ValidUntil.AddDate(0, 0, 1).UTC().Format(time.RFC3339)
	if key.Expired(now) {
		return fmt.Errorf("%w: key-id %q was trusted until the end of %s UTC and binaries refuse it (and everything it signed) from %s; sign with a successor key whose line ends later",
			ErrKeyPastEnd, key.KeyID, end, cut)
	}
	if key.Expired(lic.NotAfter) {
		return fmt.Errorf("%w: not_after %s is after the end of %s UTC, the validity end of key-id %q; binaries refuse that key, and every licence it signed, from %s. Use a shorter term (not_after before %s), or sign with a successor key whose line ends later",
			ErrNotAfterPastKeyEnd, lic.NotAfter.UTC().Format(time.RFC3339), end, key.KeyID, cut, cut)
	}
	return nil
}

// KeyEndMargin is how long before binaries refuse key the licence ends (key.ValidUntil + 1 day minus
// not_after); zero when the key has no end. The issuing tool reports it on success.
func KeyEndMargin(lic License, key trust.KeyInfo) time.Duration {
	if key.ValidUntil.IsZero() {
		return 0
	}
	return key.ValidUntil.AddDate(0, 0, 1).Sub(lic.NotAfter)
}

// CheckSigningKey refuses a private key that is not the private half of key, so the validity end
// checked is the end of the key that really signs. The error names the key-id only.
func CheckSigningKey(key trust.KeyInfo, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("license: the signing key is not an Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, key.PublicKey) {
		return fmt.Errorf("license: the private key is not the private half of key-id %q on its key line", key.KeyID)
	}
	return nil
}
