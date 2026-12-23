package trust

import (
	"crypto/ed25519"
	"time"
)

// AddValidUntil is Add for a key with a last valid day (UTC), as an embedded
// "keyID=base64@YYYY-MM-DD" entry gives it: Verify refuses the key with ErrKeyExpired from
// the start of the following day. Only the date of lastDay is used. It lets a caller outside
// this package (a test of an importer, for one) build the registry a binary with a dated key
// has; it adds nothing Add could not, and the key is trusted for a shorter time.
func (r *KeyRegistry) AddValidUntil(purpose Purpose, keyID string, pub ed25519.PublicKey, lastDay time.Time) error {
	y, m, d := lastDay.UTC().Date()
	return r.add(purpose, keyID, pub, time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC))
}
