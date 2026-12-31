package trust

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// LICENSE-TAILS-1: a key's validity end is judged at the later of the verifier's clock and the
// registry's time floor (RaiseTimeFloor), the floor the licence is judged at.

var floorDay = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

func datedKey(t *testing.T, lastDay time.Time) (*KeyRegistry, []byte, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	r := NewRegistry()
	require.NoError(t, r.AddValidUntil(PurposeUpdate, "upd-dated", pub, lastDay))
	msg := []byte("m")
	return r, msg, ed25519.Sign(priv, msg)
}

// TestTimeFloor_ExpiredKeyStaysExpiredOnSetBackClock: a key whose last valid day ended before
// the floor stays ErrKeyExpired on a clock set back to when it was in date, however far, and
// the error says the floor was used.
func TestTimeFloor_ExpiredKeyStaysExpiredOnSetBackClock(t *testing.T) {
	r, msg, sig := datedKey(t, floorDay.AddDate(0, 0, -10))
	for _, back := range []time.Duration{15 * 24 * time.Hour, 60 * 24 * time.Hour, 3650 * 24 * time.Hour} {
		r.now = func() time.Time { return floorDay.Add(-back) }
		r.floor = time.Time{}
		require.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig), "premise: without a floor the set-back clock revives the key")

		r.RaiseTimeFloor(floorDay)
		err := r.Verify(PurposeUpdate, "upd-dated", msg, sig)
		require.ErrorIs(t, err, ErrKeyExpired, "clock set back %s", back)
		require.Contains(t, err.Error(), "time floor 2027-03-01")
		require.Contains(t, err.Error(), "set back")
	}
}

// TestTimeFloor_InDateKeyNotRemovedByClockBehindFloor: a clock behind the floor never makes a
// key that is in date at the floor untrusted.
func TestTimeFloor_InDateKeyNotRemovedByClockBehindFloor(t *testing.T) {
	r, msg, sig := datedKey(t, floorDay.AddDate(0, 0, 30))
	r.RaiseTimeFloor(floorDay)
	for _, back := range []time.Duration{time.Hour, 365 * 24 * time.Hour, 3650 * 24 * time.Hour} {
		r.now = func() time.Time { return floorDay.Add(-back) }
		require.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig), "clock %s behind the floor", back)
	}
}

// TestTimeFloor_ClockAfterFloorIsUnchanged: with the clock at or after the floor, the verdict
// is the clock's, and an expired key's error does not mention the floor.
func TestTimeFloor_ClockAfterFloorIsUnchanged(t *testing.T) {
	r, msg, sig := datedKey(t, floorDay.AddDate(0, 0, 5))
	r.RaiseTimeFloor(floorDay)
	r.now = func() time.Time { return floorDay.AddDate(0, 0, 5).Add(23 * time.Hour) }
	require.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig))
	r.now = func() time.Time { return floorDay.AddDate(0, 0, 6) }
	err := r.Verify(PurposeUpdate, "upd-dated", msg, sig)
	require.ErrorIs(t, err, ErrKeyExpired)
	require.NotContains(t, err.Error(), "time floor")
}

// TestTimeFloor_OnlyRises: an earlier or zero floor never lowers the one set, so a later
// caller cannot undo the build-date floor.
func TestTimeFloor_OnlyRises(t *testing.T) {
	r, msg, sig := datedKey(t, floorDay.AddDate(0, 0, -1))
	r.now = func() time.Time { return floorDay.AddDate(-1, 0, 0) }
	r.RaiseTimeFloor(floorDay)
	r.RaiseTimeFloor(floorDay.AddDate(0, 0, -100))
	r.RaiseTimeFloor(time.Time{})
	require.ErrorIs(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig), ErrKeyExpired)
}

// TestTimeFloor_VerifySetUsesFloor: the signature-set path (licences and bundles) refuses a
// key expired at the floor the same way.
func TestTimeFloor_VerifySetUsesFloor(t *testing.T) {
	r, msg, sig := datedKey(t, floorDay.AddDate(0, 0, -1))
	r.now = func() time.Time { return floorDay.AddDate(0, 0, -30) }
	set := &SignatureSet{Signatures: []Signature{NewEd25519Signature("upd-dated", sig)}}
	_, err := r.VerifySet(PurposeUpdate, msg, set)
	require.NoError(t, err, "premise")
	r.RaiseTimeFloor(floorDay)
	_, err = r.VerifySet(PurposeUpdate, msg, set)
	require.ErrorIs(t, err, ErrKeyExpired)
}
