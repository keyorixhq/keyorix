package trust

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestAddValidUntil: a key added with a last valid day verifies until the end of that day
// (UTC) and is ErrKeyExpired from the next day, like an embedded "@YYYY-MM-DD" key; only the
// date of lastDay counts.
func TestAddValidUntil(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	r := NewRegistry()
	lastDay := time.Date(2027, 6, 30, 15, 4, 5, 0, time.FixedZone("x", 3*3600)) // 12:04:05 UTC
	require.NoError(t, r.AddValidUntil(PurposeUpdate, "upd-dated", pub, lastDay))
	msg := []byte("m")
	sig := ed25519.Sign(priv, msg)

	r.now = func() time.Time { return time.Date(2027, 6, 30, 23, 59, 59, 0, time.UTC) }
	require.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig))
	r.now = func() time.Time { return time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC) }
	require.ErrorIs(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig), ErrKeyExpired)
}
