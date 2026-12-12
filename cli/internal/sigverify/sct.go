package sigverify

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// sct is one RFC 6962 SignedCertificateTimestamp (v1) from the leaf's embedded list.
type sct struct {
	logID      [sha256.Size]byte
	timestamp  uint64 // milliseconds since the epoch
	extensions []byte
	hashAlg    byte
	sigAlg     byte
	signature  []byte
}

// checkSCT: at least one embedded SCT from a CT log of the trusted root, inside that log's
// validity window, verifies over the precertificate entry rebuilt from the leaf (its TBS
// without the SCT list extension, and the issuing CA's key hash). SCTs from logs the root
// does not hold are skipped, as sigstore-go and cosign do.
func checkSCT(st *state) *Error {
	leaf := st.bundle.leaf
	raw, ok := extension(leaf, oidSCTList)
	if !ok {
		return fail(ReasonSCT, nil, "signing certificate carries no embedded SCT, so its issuance was not logged in certificate transparency")
	}
	scts, err := parseSCTList(raw)
	if err != nil {
		return fail(ReasonSCT, err, "signing certificate SCT list: %v", err)
	}
	var issuer *x509.Certificate
	for _, ca := range st.root.cas {
		if issuer = issuerIn(leaf, ca); issuer != nil {
			break
		}
	}
	if issuer == nil {
		return fail(ReasonSCT, nil, "the issuer of the signing certificate is not in the trusted root, so its SCT cannot be checked")
	}
	tbs, err := precertTBS(leaf.RawTBSCertificate)
	if err != nil {
		return fail(ReasonSCT, err, "rebuild the precertificate of the signing certificate: %v", err)
	}
	if len(tbs) >= 1<<24 { // the SCT signed struct carries the TBS length in 24 bits
		return fail(ReasonSCT, nil, "the precertificate of the signing certificate is too large to check its SCT")
	}
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	var why []string
	for _, s := range scts {
		lk, ok := st.root.ctlogs[s.logID]
		if !ok {
			why = append(why, fmt.Sprintf("log %x is not in the trusted root", s.logID[:4]))
			continue
		}
		if lk.key == nil {
			why = append(why, fmt.Sprintf("log %s uses an unsupported key type", describeKey(lk)))
			continue
		}
		if s.timestamp > math.MaxInt64 {
			why = append(why, fmt.Sprintf("log %s: SCT timestamp %d is out of range", lk.baseURL, s.timestamp))
			continue
		}
		at := time.UnixMilli(int64(s.timestamp)).UTC() // #nosec G115 -- bounded by the MaxInt64 check above
		if !lk.validFor.contains(at) {
			why = append(why, fmt.Sprintf("log %s is valid %s, not at %s", lk.baseURL, lk.validFor, at.Format(time.RFC3339)))
			continue
		}
		if s.hashAlg != 4 || s.sigAlg != 3 { // sha256, ecdsa
			why = append(why, fmt.Sprintf("log %s: signature algorithm %d/%d is not ECDSA with SHA-256", lk.baseURL, s.hashAlg, s.sigAlg))
			continue
		}
		h := sha256.Sum256(sctSignedData(s, issuerKeyHash, tbs))
		if !ecdsa.VerifyASN1(lk.key, h[:], s.signature) {
			why = append(why, fmt.Sprintf("log %s: signature does not verify", lk.baseURL))
			continue
		}
		return nil
	}
	return fail(ReasonSCT, nil, "no embedded SCT verifies against a CT log of the trusted root (%s)", strings.Join(why, "; "))
}

// sctSignedData is the RFC 6962 §3.2 digitally-signed struct for a precert_entry.
func sctSignedData(s sct, issuerKeyHash [sha256.Size]byte, tbs []byte) []byte {
	b := make([]byte, 0, 50+len(tbs)+len(s.extensions))
	b = append(b, 0, 0) // sct_version v1, signature_type certificate_timestamp
	b = binary.BigEndian.AppendUint64(b, s.timestamp)
	b = append(b, 0, 1) // entry_type precert_entry
	b = append(b, issuerKeyHash[:]...)
	// The caller bounds len(tbs) below 1<<24; s.extensions was read through a 16-bit length prefix.
	b = append(b, byte(len(tbs)>>16), byte(len(tbs)>>8), byte(len(tbs))) // #nosec G115 -- len(tbs) < 1<<24, checked in checkSCT
	b = append(b, tbs...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(s.extensions))) // #nosec G115 -- parsed from a 16-bit length prefix
	return append(b, s.extensions...)
}

// tlsReader reads the TLS presentation-language encoding RFC 6962 uses.
type tlsReader struct {
	b   []byte
	err error
}

func (r *tlsReader) next(n int) []byte {
	if r.err != nil || n > len(r.b) {
		r.err = errors.New("truncated")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *tlsReader) u8() byte {
	if v := r.next(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *tlsReader) u16() int {
	if v := r.next(2); v != nil {
		return int(binary.BigEndian.Uint16(v))
	}
	return 0
}

func parseSCTList(ext []byte) ([]sct, error) {
	var list []byte
	if rest, err := asn1.Unmarshal(ext, &list); err != nil || len(rest) > 0 {
		return nil, errors.New("not a DER OCTET STRING")
	}
	r := &tlsReader{b: list}
	body := &tlsReader{b: r.next(r.u16())}
	if r.err != nil || len(r.b) > 0 {
		return nil, errors.New("list length does not match its content")
	}
	var out []sct
	for len(body.b) > 0 {
		one := &tlsReader{b: body.next(body.u16())}
		if body.err != nil {
			return nil, errors.New("truncated SCT")
		}
		var s sct
		if v := one.u8(); v != 0 {
			return nil, fmt.Errorf("SCT version %d, only v1 is supported", v)
		}
		copy(s.logID[:], one.next(sha256.Size))
		if ts := one.next(8); ts != nil {
			s.timestamp = binary.BigEndian.Uint64(ts)
		}
		s.extensions = one.next(one.u16())
		s.hashAlg, s.sigAlg = one.u8(), one.u8()
		s.signature = one.next(one.u16())
		if one.err != nil || len(one.b) > 0 {
			return nil, errors.New("malformed SCT")
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("empty SCT list")
	}
	return out, nil
}

// precertTBS rebuilds the TBSCertificate the CT log signed: the leaf's TBS with the SCT
// list extension removed and everything else byte for byte unchanged (RFC 6962 §3.1, the
// final certificate's extensions are the precertificate's minus the poison plus the list).
func precertTBS(rawTBS []byte) ([]byte, error) {
	var tbs asn1.RawValue
	if rest, err := asn1.Unmarshal(rawTBS, &tbs); err != nil || len(rest) > 0 || tbs.Tag != asn1.TagSequence {
		return nil, errors.New("malformed TBSCertificate")
	}
	var out []byte
	removed := 0
	for b := tbs.Bytes; len(b) > 0; {
		var field asn1.RawValue
		var err error
		if b, err = asn1.Unmarshal(b, &field); err != nil {
			return nil, errors.New("malformed TBSCertificate field")
		}
		if field.Class != asn1.ClassContextSpecific || field.Tag != 3 {
			out = append(out, field.FullBytes...)
			continue
		}
		var exts asn1.RawValue
		if rest, err := asn1.Unmarshal(field.Bytes, &exts); err != nil || len(rest) > 0 || exts.Tag != asn1.TagSequence {
			return nil, errors.New("malformed extensions")
		}
		var kept []byte
		for e := exts.Bytes; len(e) > 0; {
			var ext asn1.RawValue
			if e, err = asn1.Unmarshal(e, &ext); err != nil {
				return nil, errors.New("malformed extension")
			}
			var parsed struct {
				ID       asn1.ObjectIdentifier
				Critical bool `asn1:"optional"`
				Value    []byte
			}
			if rest, err := asn1.Unmarshal(ext.FullBytes, &parsed); err != nil || len(rest) > 0 {
				return nil, errors.New("malformed extension")
			}
			if parsed.ID.Equal(oidSCTList) {
				removed++
				continue
			}
			kept = append(kept, ext.FullBytes...)
		}
		if len(kept) == 0 {
			continue
		}
		seq, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: kept})
		if err != nil {
			return nil, err
		}
		wrapped, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: seq})
		if err != nil {
			return nil, err
		}
		out = append(out, wrapped...)
	}
	if removed != 1 {
		return nil, fmt.Errorf("%d SCT list extensions, want exactly 1", removed)
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: out})
}
