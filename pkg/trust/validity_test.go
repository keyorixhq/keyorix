package trust

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixedClock is the injected verifier clock: these tests never read the real one.
func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

// datedRegistry trusts one key under "upd-dated" with the given spec suffix ("" for none) and
// returns the registry and a signature over msg by that key.
func datedRegistry(t *testing.T, suffix string, msg []byte) (*KeyRegistry, []byte) {
	t.Helper()
	pub, priv, err := GenerateKey()
	require.NoError(t, err)
	parsed, err := parseKeySpec("upd-dated=" + EncodePublicKeyBase64(pub) + suffix)
	require.NoError(t, err)
	r := NewRegistry()
	require.NoError(t, r.add(PurposeUpdate, "upd-dated", parsed["upd-dated"].pub, parsed["upd-dated"].expires))
	return r, ed25519.Sign(priv, msg)
}

// TestVerify_KeyValidityEnd: a key listed as "id=b64@2027-06-01" verifies through the last
// nanosecond of 2027-06-01 UTC and is refused from 2027-06-02 00:00 UTC, with ErrKeyExpired
// naming the key-id and the date, even though the signature itself is valid.
func TestVerify_KeyValidityEnd(t *testing.T) {
	msg := []byte("manifest bytes")
	r, sig := datedRegistry(t, "@2027-06-01", msg)

	for _, now := range []time.Time{
		time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 6, 1, 23, 59, 59, 999999999, time.UTC),
	} {
		r.now = fixedClock(now)
		assert.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig), "not yet expired at %s", now)
	}

	for _, now := range []time.Time{
		time.Date(2027, 6, 2, 0, 0, 0, 0, time.UTC),
		time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		r.now = fixedClock(now)
		err := r.Verify(PurposeUpdate, "upd-dated", msg, sig)
		require.ErrorIs(t, err, ErrKeyExpired, "expired at %s", now)
		assert.NotErrorIs(t, err, ErrBadSignature)
		assert.Contains(t, err.Error(), `key-id "upd-dated"`)
		assert.Contains(t, err.Error(), "2027-06-01")
		assert.Contains(t, err.Error(), "update")
	}
}

// TestVerify_KeyValidityEndUsesUTC: the end of the named day is UTC, whatever zone the
// verifier's clock reports.
func TestVerify_KeyValidityEndUsesUTC(t *testing.T) {
	msg := []byte("license payload")
	r, sig := datedRegistry(t, "@2027-06-01", msg)
	east := time.FixedZone("UTC+14", 14*3600)
	west := time.FixedZone("UTC-12", -12*3600)

	// 2027-06-02 08:00 in UTC+14 is still 2027-06-01 18:00 UTC: trusted.
	r.now = fixedClock(time.Date(2027, 6, 2, 8, 0, 0, 0, east))
	assert.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig))
	// 2027-06-01 13:00 in UTC-12 is already 2027-06-02 01:00 UTC: refused.
	r.now = fixedClock(time.Date(2027, 6, 1, 13, 0, 0, 0, west))
	assert.ErrorIs(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig), ErrKeyExpired)
}

// TestVerify_UndatedKeyNeverExpires: the old "id=b64" format keeps working unchanged.
func TestVerify_UndatedKeyNeverExpires(t *testing.T) {
	msg := []byte("manifest bytes")
	r, sig := datedRegistry(t, "", msg)
	r.now = fixedClock(time.Date(9999, 12, 31, 23, 0, 0, 0, time.UTC))
	assert.NoError(t, r.Verify(PurposeUpdate, "upd-dated", msg, sig))
}

// TestVerify_ExpiredKeyStillChecksOtherKeys: an expired key refuses only itself; another key
// of the same purpose (the rotation successor) still verifies, and a bad signature under an
// expired key is refused too.
func TestVerify_ExpiredKeyStillChecksOtherKeys(t *testing.T) {
	oldPub, oldPriv, err := GenerateKey()
	require.NoError(t, err)
	newPub, newPriv, err := GenerateKey()
	require.NoError(t, err)
	parsed, err := parseKeySpec("upd-old=" + EncodePublicKeyBase64(oldPub) + "@2027-01-31,upd-new=" + EncodePublicKeyBase64(newPub) + "@2028-01-31")
	require.NoError(t, err)
	r := NewRegistry()
	for id, k := range parsed {
		require.NoError(t, r.add(PurposeUpdate, id, k.pub, k.expires))
	}
	r.now = fixedClock(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC))
	msg := []byte("m")
	assert.ErrorIs(t, r.Verify(PurposeUpdate, "upd-old", msg, ed25519.Sign(oldPriv, msg)), ErrKeyExpired)
	assert.ErrorIs(t, r.Verify(PurposeUpdate, "upd-old", msg, []byte("garbage")), ErrKeyExpired)
	assert.NoError(t, r.Verify(PurposeUpdate, "upd-new", msg, ed25519.Sign(newPriv, msg)))
}

func TestParseKeySpec_ValidityEnd(t *testing.T) {
	pub, _, err := GenerateKey()
	require.NoError(t, err)
	b64 := EncodePublicKeyBase64(pub)

	parsed, err := parseKeySpec("old=" + b64 + ", dated = " + b64 + "@2028-02-29 ")
	require.NoError(t, err)
	assert.True(t, parsed["old"].expires.IsZero(), "an entry without @date has no validity end")
	assert.Equal(t, time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC), parsed["dated"].expires,
		"the key is refused from 00:00 UTC on the day after the named day")
	assert.Equal(t, []byte(pub), []byte(parsed["dated"].pub))
}

func TestParseKeySpec_RejectsBadValidityEnd(t *testing.T) {
	pub, _, err := GenerateKey()
	require.NoError(t, err)
	b64 := EncodePublicKeyBase64(pub)
	for _, bad := range []string{
		"@",                     // empty date
		"@2027-02-30",           // not a calendar date
		"@2027-02-29",           // 2027 is not a leap year
		"@2027-13-01",           // month 13
		"@2027-1-1",             // not zero-padded
		"@27-01-01",             // two-digit year
		"@2027-01-01T00:00:00Z", // a timestamp, not a date
		"@2027/01/01",
		"@2027-01-01@2028-01-01",
		"@+2027-01-01",
		"@tomorrow",
	} {
		_, err := parseKeySpec("upd-x=" + b64 + bad)
		require.Error(t, err, "suffix %q", bad)
		assert.Contains(t, err.Error(), `key "upd-x"`, "suffix %q: the error names the key-id", bad)
		assert.Contains(t, err.Error(), "validity end", "suffix %q", bad)
	}
}

// TestParseKeySpec_RejectsDuplicateKeyIDWithDates: dates do not make a key-id unique.
func TestParseKeySpec_RejectsDuplicateKeyIDWithDates(t *testing.T) {
	pub1, _, _ := GenerateKey()
	pub2, _, _ := GenerateKey()
	for _, spec := range []string{
		"upd-2026=" + EncodePublicKeyBase64(pub1) + "@2027-01-01,upd-2026=" + EncodePublicKeyBase64(pub2) + "@2028-01-01",
		"upd-2026=" + EncodePublicKeyBase64(pub1) + ",upd-2026=" + EncodePublicKeyBase64(pub1) + "@2028-01-01",
	} {
		_, err := parseKeySpec(spec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `duplicate key-id "upd-2026"`)
	}
}

// TestDefaultRegistry_DatedKeys: the embedded lists carry the validity end through to Verify,
// and a malformed date fails the registry construction (a build misconfiguration).
func TestDefaultRegistry_DatedKeys(t *testing.T) {
	updPub, updPriv, err := GenerateKey()
	require.NoError(t, err)
	licPub, licPriv, err := GenerateKey()
	require.NoError(t, err)
	origU, origL := updateKeysB64, licenseKeysB64
	t.Cleanup(func() { updateKeysB64, licenseKeysB64 = origU, origL })

	updateKeysB64 = "upd-1=" + EncodePublicKeyBase64(updPub) + "@2027-06-01"
	licenseKeysB64 = "lic-1=" + EncodePublicKeyBase64(licPub)
	r, err := DefaultRegistry()
	require.NoError(t, err)
	msg := []byte("m")
	r.now = fixedClock(time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC))
	assert.NoError(t, r.Verify(PurposeUpdate, "upd-1", msg, ed25519.Sign(updPriv, msg)))
	r.now = fixedClock(time.Date(2027, 6, 2, 0, 0, 0, 0, time.UTC))
	assert.ErrorIs(t, r.Verify(PurposeUpdate, "upd-1", msg, ed25519.Sign(updPriv, msg)), ErrKeyExpired)
	assert.NoError(t, r.Verify(PurposeLicense, "lic-1", msg, ed25519.Sign(licPriv, msg)), "the undated license key is unaffected")

	updateKeysB64 = "upd-1=" + EncodePublicKeyBase64(updPub) + "@2027-06-31"
	_, err = DefaultRegistry()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "validity end"), err.Error())
}
