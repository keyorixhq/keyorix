package trust

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// order8Point is a canonical encoding of a point of order 8; its multiples are the whole
// small-order subgroup (it is cyclic of order 8). The test checks the order rather than
// trusting the constant.
const order8Point = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"

// edPoint is an affine point on edwards25519 (-x^2 + y^2 = 1 + d x^2 y^2 mod p). The test does
// its own arithmetic with math/big instead of importing an Edwards library: the cli module
// imports this package, and a test dependency here would be one of its go.sum entries too.
type edPoint struct{ x, y *big.Int }

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edD = func() *big.Int { // -121665 / 121666
		d := new(big.Int).ModInverse(big.NewInt(121666), edP)
		d.Mul(d, big.NewInt(-121665))
		return d.Mod(d, edP)
	}()
)

func edMod(v *big.Int) *big.Int { return v.Mod(v, edP) }

func edInv(v *big.Int) *big.Int { return new(big.Int).ModInverse(v, edP) }

// edDecode decodes a canonical 32-byte encoding (RFC 8032 section 5.1.3).
func edDecode(t *testing.T, enc []byte) edPoint {
	t.Helper()
	le := make([]byte, 32)
	for i := range 32 {
		le[31-i] = enc[i]
	}
	sign := le[0] >> 7
	le[0] &= 0x7f
	y := new(big.Int).SetBytes(le)
	require.Negative(t, y.Cmp(edP), "not a canonical encoding")
	y2 := edMod(new(big.Int).Mul(y, y))
	u := edMod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := edMod(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)))
	x2 := edMod(new(big.Int).Mul(u, edInv(v)))
	x := new(big.Int).Exp(x2, new(big.Int).Div(new(big.Int).Add(edP, big.NewInt(3)), big.NewInt(8)), edP)
	if edMod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		sqrtM1 := new(big.Int).Exp(big.NewInt(2), new(big.Int).Div(new(big.Int).Sub(edP, big.NewInt(1)), big.NewInt(4)), edP)
		x = edMod(x.Mul(x, sqrtM1))
	}
	require.Zero(t, edMod(new(big.Int).Mul(x, x)).Cmp(x2), "not on the curve")
	if x.Bit(0) != uint(sign) {
		x = edMod(new(big.Int).Neg(x))
	}
	return edPoint{x, y}
}

func (a edPoint) add(b edPoint) edPoint {
	xx := new(big.Int).Mul(a.x, b.x)
	yy := new(big.Int).Mul(a.y, b.y)
	dxy := edMod(new(big.Int).Mul(edD, new(big.Int).Mul(xx, yy)))
	x := new(big.Int).Add(new(big.Int).Mul(a.x, b.y), new(big.Int).Mul(b.x, a.y))
	x = edMod(x.Mul(x, edInv(new(big.Int).Add(big.NewInt(1), dxy))))
	y := new(big.Int).Add(yy, xx)
	y = edMod(y.Mul(y, edInv(edMod(new(big.Int).Sub(big.NewInt(1), dxy)))))
	return edPoint{x, y}
}

func (a edPoint) bytes() []byte {
	be := a.y.FillBytes(make([]byte, 32))
	enc := make([]byte, 32)
	for i := range 32 {
		enc[i] = be[31-i]
	}
	enc[31] |= byte(a.x.Bit(0)) << 7
	return enc
}

func (a edPoint) isIdentity() bool { return a.x.Sign() == 0 && a.y.Cmp(big.NewInt(1)) == 0 }

// weakKeyEncodings derives every 32-byte string Add must refuse because of a point problem
// it can name: each small-order point with both sign bits (the sign bit set on an x = 0 point
// is itself non-canonical), and every encoding of y >= p (y = p+0 .. p+18, both sign bits).
func weakKeyEncodings(t *testing.T) map[string]string {
	t.Helper()
	raw, err := hex.DecodeString(order8Point)
	require.NoError(t, err)
	gen := edDecode(t, raw)
	require.Equal(t, raw, gen.bytes(), "decode/encode round trip")
	two := gen.add(gen)
	four := two.add(two)
	require.False(t, four.isIdentity(), "the generator must have order 8, not 4 or less")
	require.True(t, four.add(four).isIdentity(), "the generator must have order 8")

	out := map[string]string{}
	p := edPoint{big.NewInt(0), big.NewInt(1)}
	for k := range 8 {
		enc := p.bytes()
		out[hex.EncodeToString(enc)] = fmt.Sprintf("[%d]T", k)
		enc[31] ^= 0x80
		out[hex.EncodeToString(enc)] = fmt.Sprintf("[%d]T with the sign bit flipped", k)
		p = p.add(gen)
	}
	for v := range 19 {
		enc := make([]byte, 32)
		enc[0] = byte(0xed + v)
		for i := 1; i < 31; i++ {
			enc[i] = 0xff
		}
		enc[31] = 0x7f
		out[hex.EncodeToString(enc)] = fmt.Sprintf("y = p+%d", v)
		enc[31] = 0xff
		out[hex.EncodeToString(enc)] = fmt.Sprintf("y = p+%d, sign bit set", v)
	}
	// Flipping the sign bit of a small-order point with x != 0 gives its negation, which is in
	// the set already; on the two x = 0 points it gives a non-canonical encoding.
	require.Len(t, out, 8+2+38, "8 small-order points, 2 sign-bit-set x = 0 encodings, 19 values of y >= p x 2 sign bits")
	return out
}

// TestRegistry_AddRefusesEverySmallOrderAndNonCanonicalKey: every small-order point, under
// every encoding, and every non-canonical encoding is refused with ErrWeakPublicKey, and the
// error names the key-id and the purpose.
func TestRegistry_AddRefusesEverySmallOrderAndNonCanonicalKey(t *testing.T) {
	for encHex, what := range weakKeyEncodings(t) {
		enc, _ := hex.DecodeString(encHex)
		r := NewRegistry()
		err := r.Add(PurposeLicense, "lic-weak", ed25519.PublicKey(enc))
		require.ErrorIs(t, err, ErrWeakPublicKey, "%s (%s) must be refused", what, encHex)
		assert.Contains(t, err.Error(), `key-id "lic-weak"`)
		assert.Contains(t, err.Error(), `purpose "license"`)
		assert.Empty(t, r.KeyIDs(PurposeLicense), "%s: nothing is registered", what)
	}
}

// TestSmallOrderKeysMatchesTheCurve: the hard-coded list Add (and trust-keys.sh) compares
// against is exactly the set of small-order points derived above, sign bit masked.
func TestSmallOrderKeysMatchesTheCurve(t *testing.T) {
	derived := map[string]bool{}
	for encHex, what := range weakKeyEncodings(t) {
		if what[0] != '[' {
			continue // the y >= p rows
		}
		enc, _ := hex.DecodeString(encHex)
		enc[31] &= 0x7f
		derived[hex.EncodeToString(enc)] = true
	}
	// y = p and y = p+1 are non-canonical encodings of the order-4 point and the identity.
	derived["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"] = true
	derived["eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"] = true
	listed := map[string]bool{}
	for _, k := range smallOrderKeys {
		listed[hex.EncodeToString(k)] = true
	}
	assert.Equal(t, derived, listed)
}

// TestCheckPublicKey_NonCanonicalBoundary: y = p-1 (canonical, the order-2 point) and the
// values just below the y >= p range with other high bytes are not called non-canonical.
func TestCheckPublicKey_NonCanonicalBoundary(t *testing.T) {
	enc := make([]byte, 32)
	for i := range enc {
		enc[i] = 0xff
	}
	enc[31] = 0x7f
	enc[15] = 0xfe // y < p: one middle byte below ff
	assert.NotContains(t, checkPublicKey(enc), "non-canonical")
	enc[15] = 0xff
	enc[0] = 0xec // y = p-1
	assert.Equal(t, "a small-order point", checkPublicKey(enc))
	enc[0] = 0xed // y = p
	assert.NotEmpty(t, checkPublicKey(enc))
	enc[0] = 0xf0 // y = p+3
	assert.Equal(t, "a non-canonical point encoding (y >= p)", checkPublicKey(enc))
}

// TestRegistry_AddAcceptsGeneratedKeys: the refusal never hits a real key.
func TestRegistry_AddAcceptsGeneratedKeys(t *testing.T) {
	r := NewRegistry()
	for i := range 200 {
		pub, _, err := GenerateKey()
		require.NoError(t, err)
		require.NoError(t, r.Add(PurposeUpdate, fmt.Sprintf("upd-%d", i), pub))
	}
}

// TestDefaultRegistry_RefusesSmallOrderEmbeddedKey: an embedded identity-point key fails the
// registry construction (the CLI stops with "load trusted keys", the server degrades to the
// baseline), so no verify ever runs under it.
func TestDefaultRegistry_RefusesSmallOrderEmbeddedKey(t *testing.T) {
	origU := updateKeysB64
	t.Cleanup(func() { updateKeysB64 = origU })
	updateKeysB64 = "upd-identity=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	_, err := DefaultRegistry()
	require.ErrorIs(t, err, ErrWeakPublicKey)
	assert.Contains(t, err.Error(), "small-order")
}
