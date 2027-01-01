package trust

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// SECREVIEW-TAILS-JAN01-1: VerifySetAt judges validity ends no earlier than the time the caller
// judges the signed content at (the licence gate's clock mark or floor); it only brings an
// expiry closer and never replaces the registry's clock or floor.

func TestVerifySetAt_JudgedAtLaterTime(t *testing.T) {
	r, msg, sig := datedKey(t, floorDay.AddDate(0, 0, -1))
	r.now = func() time.Time { return floorDay.AddDate(0, 0, -30) }
	set := &SignatureSet{Signatures: []Signature{NewEd25519Signature("upd-dated", sig)}}

	_, err := r.VerifySetAt(PurposeUpdate, msg, set, time.Time{})
	require.NoError(t, err, "zero at is VerifySet")
	_, err = r.VerifySetAt(PurposeUpdate, msg, set, floorDay.AddDate(0, 0, -60))
	require.NoError(t, err, "an at earlier than the clock changes nothing")

	_, err = r.VerifySetAt(PurposeUpdate, msg, set, floorDay)
	require.ErrorIs(t, err, ErrKeyExpired)
	require.Contains(t, err.Error(), "2027-03-01T00:00:00Z, the time the signed content is judged at")
	require.Contains(t, err.Error(), "set back")

	// at never lowers the floor, and the floor keeps its own wording when it is the later one.
	r.RaiseTimeFloor(floorDay.AddDate(0, 0, 5))
	_, err = r.VerifySetAt(PurposeUpdate, msg, set, floorDay.AddDate(0, 0, -60))
	require.ErrorIs(t, err, ErrKeyExpired)
	require.Contains(t, err.Error(), "time floor 2027-03-06")
}
