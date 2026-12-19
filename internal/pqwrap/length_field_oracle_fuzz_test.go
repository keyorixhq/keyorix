package pqwrap

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"
)

// Arithmetic-conversion oracle for the envelope's 2-byte sealed-length field.
//
// encode narrows len(Sealed) from int to uint16. Marshal is the only
// production caller and bounds the length first, so the narrowing is exact.
// The oracle checks that claim against a math/big reference instead of
// against the same bound constants the production code uses:
//
//   - the length field read back from the wire, as a big integer, equals the
//     sealed length as a big integer (no wrap-around, no silent truncation);
//   - Marshal accepts exactly the lengths of 1..MaxKeySize key bytes plus the
//     28 bytes of AEAD overhead (12 nonce + 16 tag) and refuses every other
//     length, including every length at or above 1<<16, where a 16-bit field
//     would wrap;
//   - the encoded size equals EnvelopeSize, and ParseEnvelope reads back the
//     same sealed length.
//
// envelopeLengthViolation takes the encoder as a parameter so a test can run
// the same oracle against a deliberately unchecked encoder and prove the
// oracle notices.

const (
	// aeadOverheadRef restates the wire format (12-byte nonce + 16-byte tag)
	// rather than reusing aeadOverhead, so a change to the constant is seen.
	aeadOverheadRef = 12 + 16
	// lengthProbeSpan covers 0 .. 2*65536+15: both sides of the 16-bit
	// boundary and the first wrap of a valid length (65536 + 28 .. 65536 + 92).
	lengthProbeSpan = 2*65536 + 16
)

// envelopeLengthViolation returns a description of the first oracle failure
// for a sealed key of length n, or nil when marshal behaves as the reference.
func envelopeLengthViolation(marshal func(*Envelope) ([]byte, error), n int, suiteSel uint8) error {
	suite := SuiteX25519MLKEM768
	if suiteSel&1 == 1 {
		suite = SuiteX25519MLKEM1024
	}
	params := suites[suite]
	e := &Envelope{
		Version:         Version,
		Suite:           suite,
		Purpose:         PurposeDEK,
		X25519Ephemeral: make([]byte, x25519Size),
		MLKEMCiphertext: make([]byte, params.ctSize),
		Sealed:          make([]byte, n),
	}
	for i := range e.Sealed {
		e.Sealed[i] = byte(i*7 + 1)
	}

	bigN := big.NewInt(int64(n))
	lo := big.NewInt(aeadOverheadRef) // exclusive: at least one key byte
	hi := big.NewInt(aeadOverheadRef + MaxKeySize)
	wantOK := bigN.Cmp(lo) > 0 && bigN.Cmp(hi) <= 0

	out, err := marshal(e)
	if err != nil {
		if wantOK {
			return fmt.Errorf("sealed length %s is in range but Marshal refused it: %v", bigN, err)
		}
		return nil
	}
	if !wantOK {
		return fmt.Errorf("sealed length %s is out of range but Marshal accepted it", bigN)
	}

	fieldOff := len(out) - n - lenFieldSize
	if fieldOff < 0 {
		return fmt.Errorf("encoding of %s sealed bytes is only %d bytes long", bigN, len(out))
	}
	field := new(big.Int).SetUint64(uint64(binary.BigEndian.Uint16(out[fieldOff:])))
	if field.Cmp(bigN) != 0 {
		return fmt.Errorf("length field reads %s but sealed length is %s", field, bigN)
	}
	wantSize := big.NewInt(int64(headerSize + x25519Size + params.ctSize + lenFieldSize))
	wantSize.Add(wantSize, bigN)
	if got := big.NewInt(int64(len(out))); got.Cmp(wantSize) != 0 {
		return fmt.Errorf("encoded size %s, reference %s", got, wantSize)
	}
	if es := EnvelopeSize(suite, n-aeadOverheadRef); es != len(out) {
		return fmt.Errorf("EnvelopeSize %d disagrees with encoded size %d", es, len(out))
	}
	back, err := ParseEnvelope(out)
	if err != nil {
		return fmt.Errorf("ParseEnvelope refused Marshal output for sealed length %s: %v", bigN, err)
	}
	if len(back.Sealed) != n {
		return fmt.Errorf("ParseEnvelope read %d sealed bytes, wrote %s", len(back.Sealed), bigN)
	}
	return nil
}

// lengthBoundarySeeds are the sealed lengths where a 16-bit narrowing or an
// off-by-one in the accepted range would show: the range edges, the 16-bit
// edges, and valid lengths shifted by exactly 1<<16 (which a wrapping
// conversion would map back into the valid range).
func lengthBoundarySeeds() []int {
	return []int{
		0, 1, aeadOverheadRef - 1, aeadOverheadRef, aeadOverheadRef + 1,
		aeadOverheadRef + MaxKeySize - 1, aeadOverheadRef + MaxKeySize, aeadOverheadRef + MaxKeySize + 1,
		0xfffe, 0xffff, 0x10000, 0x10001,
		0x10000 + aeadOverheadRef, 0x10000 + aeadOverheadRef + 1,
		0x10000 + aeadOverheadRef + MaxKeySize, 0x10000 + aeadOverheadRef + MaxKeySize + 1,
		2 * 0x10000, 2*0x10000 + 15,
	}
}

// FuzzEnvelopeLengthFieldArithmetic compares Marshal's narrowing of the sealed
// length with a math/big reference. It does not check the cryptography, the
// parser's other length rules (FuzzParseEnvelope does), or any caller other
// than Marshal.
func FuzzEnvelopeLengthFieldArithmetic(f *testing.F) {
	for _, n := range lengthBoundarySeeds() {
		f.Add(uint32(n), uint8(0))
		f.Add(uint32(n), uint8(1))
	}
	f.Fuzz(func(t *testing.T, sel uint32, suiteSel uint8) {
		n := int(sel % lengthProbeSpan)
		if err := envelopeLengthViolation((*Envelope).Marshal, n, suiteSel); err != nil {
			t.Fatal(err)
		}
	})
}

// TestEnvelopeLengthOracleCatchesUncheckedEncoder is the oracle's own control:
// encode is Marshal without the length bound (tests call it to build
// out-of-range parser input), so the oracle must report every sealed length
// that a 16-bit field cannot hold or that Marshal would refuse, and must stay
// silent for the lengths the bound lets through.
func TestEnvelopeLengthOracleCatchesUncheckedEncoder(t *testing.T) {
	unchecked := func(e *Envelope) ([]byte, error) { return e.encode(), nil }
	for _, n := range lengthBoundarySeeds() {
		inRange := n > aeadOverheadRef && n <= aeadOverheadRef+MaxKeySize
		err := envelopeLengthViolation(unchecked, n, 1)
		if inRange && err != nil {
			t.Errorf("unchecked encoder, in-range length %d: %v", n, err)
		}
		if !inRange && err == nil {
			t.Errorf("unchecked encoder, out-of-range length %d: oracle stayed silent", n)
		}
	}
}
