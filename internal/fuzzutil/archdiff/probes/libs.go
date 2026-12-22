package probes

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- SHA-1 is probed for cross-architecture parity, no security use
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/beevik/etree"
	"github.com/digitorus/pkcs7"
	"github.com/fxamacker/cbor/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"go.yaml.in/yaml/v2"
	yamlv4 "go.yaml.in/yaml/v4"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/archdiff"
)

// pad returns exactly n bytes derived from b (repeated), so a key or nonce is always valid.
// truncSigned keeps the low bits of v and sign-extends them, which is what converting an
// int64 to a signed integer type of that width does.
func truncSigned(v int64, bits int) int64 {
	if bits >= 64 {
		return v
	}
	shift := uint(64 - bits)
	return (v << shift) >> shift
}

// truncUnsigned keeps the low bits of v, which is what converting a uint64 to an unsigned
// integer type of that width does.
func truncUnsigned(v uint64, bits int) uint64 {
	if bits >= 64 {
		return v
	}
	return v & (1<<uint(bits) - 1)
}

func pad(b []byte, n int) []byte {
	out := make([]byte, n)
	if len(b) == 0 {
		return out
	}
	for i := range out {
		out[i] = b[i%len(b)] + byte(i/len(b)) // #nosec G115 -- byte wrap is intended in this fixture
	}
	return out
}

// floatOf derives a float from the seed text: its ParseFloat value when it parses, else a
// value assembled from the first eight bytes (so every byte pattern reaches the float code).
func floatOf(b []byte) float64 {
	if f, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil {
		return f
	}
	var u uint64
	for i := 0; i < 8 && i < len(b); i++ {
		u = u<<8 | uint64(b[i])
	}
	return math.Float64frombits(u)
}

func libProbes() []archdiff.Probe {
	return []archdiff.Probe{
		{
			Target:  "yaml-v4.decode-any",
			Corpora: []string{"internal/config/testdata/fuzz/FuzzYAMLV4TypedDecode", "internal/libconformance/testdata/fuzz/FuzzYAMLV4RoundTrip"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				var v any
				o.Err(yamlv4.Unmarshal(s.Bytes(0), &v))
				o.Any(v)
				out, err := yamlv4.Marshal(v)
				o.Bytes(out)
				o.Err(err)
			},
		},
		{
			Target:  "yaml-v2.decode-any",
			Corpora: []string{"internal/boundedworksweep/testdata/fuzz/Fuzz_lib_yaml_v2_RoundTrip"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				var v any
				o.Err(yaml.Unmarshal(s.Bytes(0), &v))
				o.Any(v)
				out, err := yaml.Marshal(v)
				o.Bytes(out)
				o.Err(err)
			},
		},
		{
			Target:  "toml.decode-any",
			Corpora: []string{"scripts/fuzzing/configspace/testdata/fuzz/FuzzConfigLoadValidate"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				var v map[string]any
				_, err := toml.Decode(s.Str(0), &v)
				o.Err(err)
				o.Any(v)
			},
		},
		{
			Target:  "json.decode-any",
			Corpora: []string{"internal/libconformance/testdata/fuzz/FuzzJSONStrictDecodeDifferential"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				var v any
				o.Err(json.Unmarshal(s.Bytes(0), &v))
				o.Any(v)
				dec := json.NewDecoder(bytes.NewReader(s.Bytes(0))) // nosemgrep: keyorix-unbounded-json-decoder -- the source is an in-memory corpus seed, not a stream; the decoder only exercises UseNumber and DisallowUnknownFields
				dec.UseNumber()
				dec.DisallowUnknownFields()
				var w any
				o.Err(dec.Decode(&w))
				o.Any(w)
				out, err := json.Marshal(v)
				o.Bytes(out)
				o.Err(err)
			},
		},
		{
			Target:  "cbor.decode-any",
			Corpora: []string{"internal/libconformance/testdata/fuzz/FuzzCBORRoundTrip"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				var v any
				o.Err(cbor.Unmarshal(s.Bytes(0), &v))
				o.Any(v)
				out, err := cbor.Marshal(v)
				o.Bytes(out)
				o.Err(err)
				em, _ := cbor.CanonicalEncOptions().EncMode()
				out, err = em.Marshal(v)
				o.Bytes(out)
				o.Err(err)
			},
		},
		{
			Target:  "etree.parse-write",
			Corpora: []string{"internal/libconformance/testdata/fuzz/FuzzEtreeRoundTripIdempotent", "internal/saml/testdata/fuzz/FuzzSAMLXMLGrammar"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				d := etree.NewDocument()
				o.Err(d.ReadFromBytes(s.Bytes(0)))
				out, err := d.WriteToBytes()
				o.Bytes(out)
				o.Err(err)
				d.Indent(2)
				out, err = d.WriteToBytes()
				o.Bytes(out)
				o.Err(err)
			},
		},
		{
			Target:  "xml.token-stream",
			Corpora: []string{"internal/libconformance/testdata/fuzz/FuzzXMLEtreeVsEncodingXML", "internal/libconformance/testdata/fuzz/FuzzXMLParserDifferential"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				dec := xml.NewDecoder(bytes.NewReader(s.Bytes(0)))
				dec.Strict = false
				for range 4096 {
					tok, err := dec.Token()
					if err != nil {
						if err != io.EOF {
							o.Err(err)
						}
						break
					}
					switch t := tok.(type) {
					case xml.StartElement:
						o.Str("S" + t.Name.Space + "|" + t.Name.Local)
						o.Any(t.Attr)
					case xml.EndElement:
						o.Str("E" + t.Name.Local)
					case xml.CharData:
						o.Bytes(t)
					case xml.Comment:
						o.Bytes(t)
					case xml.ProcInst:
						o.Str(t.Target)
						o.Bytes(t.Inst)
					case xml.Directive:
						o.Bytes(t)
					}
				}
			},
		},
		{
			Target:  "pkcs7.parse",
			Corpora: []string{"internal/libconformance/testdata/fuzz/FuzzPKCS7Verify", "internal/libconformance/testdata/fuzz/FuzzPKCS7DegenerateCertificate"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				p, err := pkcs7.Parse(s.Bytes(0))
				o.Err(err)
				if err == nil {
					o.Bytes(p.Content)
					o.Int(int64(len(p.Certificates)))
					o.Int(int64(len(p.Signers)))
				}
			},
		},
		{
			Target:  "jwt.parse-unverified",
			Corpora: []string{"fuzz/thirdparty/jwt/testdata/fuzz/FuzzJWTDifferential"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				claims := jwt.MapClaims{}
				tok, _, err := jwt.NewParser().ParseUnverified(s.Str(0), claims)
				o.Err(err)
				if tok != nil {
					o.Any(tok.Header)
					o.Any(map[string]any(claims))
					o.Str(tok.Method.Alg())
				}
				// HMAC-verified path with a fixed key and an injected clock
				_, err = jwt.NewParser(jwt.WithTimeFunc(func() time.Time { return time.Unix(1_700_000_000, 0) })).
					Parse(s.Str(0), func(*jwt.Token) (any, error) { return []byte("archdiff-fixed-key"), nil })
				o.Err(err)
			},
		},
		{
			Target:  "otp.hotp-base32",
			Corpora: []string{"fuzz/thirdparty/otp/testdata/fuzz/FuzzOTPBase32Secret"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				secret := strings.ToUpper(s.Str(0))
				for _, alg := range []otp.Algorithm{otp.AlgorithmSHA1, otp.AlgorithmSHA256, otp.AlgorithmSHA512} {
					code, err := hotp.GenerateCodeCustom(secret, uint64(len(s.Bytes(0)))<<33|7, hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: alg})
					o.Str(code)
					o.Err(err)
				}
			},
		},
		{
			Target: "uuid.parse",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				u, err := uuid.Parse(s.Str(0))
				o.Err(err)
				o.Bytes(u[:])
				o.Str(u.String())
				o.Uint(uint64(u.Version()))
				u2, err := uuid.FromBytes(s.Bytes(0))
				o.Err(err)
				o.Str(u2.String())
			},
		},
		{
			Target: "text.unicode-norm-idna",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				in := s.Str(0)
				o.Str(norm.NFC.String(in))
				o.Str(norm.NFD.String(in))
				o.Str(norm.NFKC.String(in))
				o.Str(norm.NFKD.String(in))
				a, err := idna.Lookup.ToASCII(in)
				o.Str(a)
				o.Err(err)
				u, err := idna.Lookup.ToUnicode(in)
				o.Str(u)
				o.Err(err)
				o.Str(strings.ToLower(in))
				o.Str(strings.ToUpper(in))
				o.Str(strings.ToValidUTF8(in, "�"))
			},
		},
		{
			Target: "strconv.float-int-format",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				in := strings.TrimSpace(s.Str(0))
				f, err := strconv.ParseFloat(in, 64)
				o.Err(err)
				o.FloatBits(f)
				o.Str(strconv.FormatFloat(f, 'g', -1, 64))
				o.Str(strconv.FormatFloat(f, 'e', 17, 64))
				o.Str(strconv.FormatFloat(f, 'f', -1, 32))
				f32, err := strconv.ParseFloat(in, 32)
				o.Err(err)
				o.Str(strconv.FormatFloat(f32, 'g', -1, 32))
				i, err := strconv.ParseInt(in, 0, 64) // nosemgrep: trailofbits.go.string-to-int-signedness-cast.string-to-int-signedness-cast -- the probe compares parse and narrowing results across architectures; the narrowing is the behaviour under test
				o.Int(i)
				o.Err(err)
				u, err := strconv.ParseUint(in, 0, 64) // nosemgrep: trailofbits.go.string-to-int-signedness-cast.string-to-int-signedness-cast -- the probe compares parse and narrowing results across architectures; the narrowing is the behaviour under test
				o.Uint(u)
				o.Err(err)
				i32, err := strconv.ParseInt(in, 10, 32)
				o.Int(i32)
				o.Err(err)
				// The narrowing the Go spec defines (keep the low bits, sign-extend) is computed
				// with shifts, so the width that differs between architectures (int) still
				// enters through strconv.IntSize.
				o.Int(truncSigned(i, strconv.IntSize))
				o.Int(truncSigned(i, 32))
				o.Uint(truncUnsigned(u, 32))
				o.Str(strconv.Quote(in))
				o.Str(strconv.QuoteToASCII(in))
			},
		},
		{
			// Expressions the Go spec lets the compiler fuse into one rounding; arm64 does, amd64
			// does not. math.FMA is the explicit fused form and must always agree.
			Target: "math.float-fusable",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				x := floatOf(s.Bytes(0))
				y := floatOf(append([]byte{1}, s.Bytes(0)...))
				z := floatOf(append([]byte{2, 3}, s.Bytes(0)...))
				o.FloatBits(x*y + z)
				o.FloatBits(x*y - z)
				o.FloatBits(z - x*y)
				o.FloatBits(x*x + y*y)
				o.FloatBits(float64(float32(x)*float32(y) + float32(z)))
			},
		},
		{
			// IEEE-754 requires these to be correctly rounded, so they must agree everywhere.
			Target: "math.float-exact",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				x := floatOf(s.Bytes(0))
				y := floatOf(append([]byte{1}, s.Bytes(0)...))
				z := floatOf(append([]byte{2, 3}, s.Bytes(0)...))
				o.FloatBits(math.FMA(x, y, z))
				o.FloatBits(float64(float32(x * y)))
				o.FloatBits(math.Sqrt(math.Abs(x)))
				o.FloatBits(math.Floor(x))
				o.FloatBits(math.Round(x))
			},
		},
		{
			// Not required to be correctly rounded; Go ships different implementations per
			// architecture (assembly on some), so a difference here is a property of the Go
			// standard library, not of this repository.
			Target: "math.float-transcendental",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				x := floatOf(s.Bytes(0))
				y := floatOf(append([]byte{1}, s.Bytes(0)...))
				o.FloatBits(math.Pow(math.Abs(x), 0.37))
				o.FloatBits(math.Exp(math.Mod(x, 700)))
				o.FloatBits(math.Log(math.Abs(x) + 1))
				o.FloatBits(math.Sin(x))
				o.FloatBits(math.Cos(x))
				o.FloatBits(math.Atan2(x, y))
				o.FloatBits(math.Hypot(x, y))
			},
		},
		{
			// A float converted to an integer type it does not fit is implementation-defined
			// in the Go spec; the result differs between amd64 and arm64.
			Target: "math.float-to-int-conv",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				x := floatOf(s.Bytes(0))
				o.Int(int64(x))
				o.Uint(uint64(x))
				o.Int(int64(int32(x)))
				o.Uint(uint64(uint32(x)))
				o.Int(int64(int8(x)))
				o.Int(int64(float32(x)))
			},
		},
		{
			Target: "math-big.parse-arith",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				a, ok := new(big.Int).SetString(strings.TrimSpace(s.Str(0)), 0)
				o.Bool(ok)
				if ok && a.BitLen() < 4096 {
					b := new(big.Int).Mul(a, a)
					o.Str(b.String())
					o.Str(new(big.Int).Sqrt(b).Text(16))
					o.Bytes(a.Bytes())
					o.Uint(a.Uint64())
					o.Int(a.Int64())
					o.Bool(a.ProbablyPrime(4))
				}
				r, ok := new(big.Rat).SetString(strings.TrimSpace(s.Str(0)))
				o.Bool(ok)
				if ok && r.Denom().BitLen() < 4096 && r.Num().BitLen() < 4096 {
					o.Str(r.FloatString(12))
					f, exact := r.Float64()
					o.FloatBits(f)
					o.Bool(exact)
				}
				f, _, err := big.ParseFloat(strings.TrimSpace(s.Str(0)), 0, 200, big.ToNearestEven)
				o.Err(err)
				if err == nil {
					o.Str(f.Text('g', 40))
				}
			},
		},
		{
			Target: "crypto-hash.digests",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b := s.Bytes(0)
				h1 := sha1.Sum(b) // #nosec G401 -- the probe compares SHA-1 output across architectures, no security use // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1
				h256 := sha256.Sum256(b)
				h512 := sha512.Sum512(b)
				b2 := blake2b.Sum512(b)
				o.Bytes(h1[:])
				o.Bytes(h256[:])
				o.Bytes(h512[:])
				o.Bytes(b2[:])
				m := hmac.New(sha256.New, pad(b, 32))
				m.Write(b)
				o.Bytes(m.Sum(nil))
				o.Bytes(pbkdf2.Key(b, pad(b, 16), 3, 48, sha256.New))
			},
		},
		{
			Target: "crypto-kdf.scrypt-argon2",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b := s.Bytes(0)
				k, err := scrypt.Key(b, pad(b, 16), 1<<8, 8, 1, 32)
				o.Bytes(k)
				o.Err(err)
				o.Bytes(argon2.IDKey(b, pad(b, 16), 1, 8*1024, 2, 32))
				o.Bytes(argon2.Key(b, pad(b, 16), 1, 8*1024, 2, 32))
			},
		},
		{
			Target: "crypto-aead.chacha20poly1305",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b := s.Bytes(0)
				a, err := chacha20poly1305.New(pad(b, chacha20poly1305.KeySize))
				if err != nil {
					panic(err)
				}
				nonce := pad(b, a.NonceSize())
				ct := a.Seal(nil, nonce, b, b)
				o.Bytes(ct)
				pt, err := a.Open(nil, nonce, ct, b)
				o.Bytes(pt)
				o.Err(err)
				// the seed itself as (possibly forged) ciphertext
				pt, err = a.Open(nil, nonce, b, nil)
				o.Bytes(pt)
				o.Err(err)
				x, err := chacha20poly1305.NewX(pad(b, chacha20poly1305.KeySize))
				if err != nil {
					panic(err)
				}
				o.Bytes(x.Seal(nil, pad(b, x.NonceSize()), b, nil))
			},
		},
		{
			Target:  "crypto-sign.ed25519-x25519",
			Corpora: []string{"internal/wycheproof/testdata/fuzz/FuzzWycheproofEd25519Verify"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b := s.Bytes(0)
				priv := ed25519.NewKeyFromSeed(pad(b, ed25519.SeedSize))
				sig := ed25519.Sign(priv, b)
				o.Bytes(sig)
				o.Bool(ed25519.Verify(priv.Public().(ed25519.PublicKey), b, sig))
				// the seed as public key and signature
				o.Bool(ed25519.Verify(pad(b, ed25519.PublicKeySize), b, pad(b, ed25519.SignatureSize)))
				pub, err := curve25519.X25519(pad(b, 32), curve25519.Basepoint)
				o.Bytes(pub)
				o.Err(err)
				shared, err := curve25519.X25519(pad(b, 32), pad(append([]byte{9}, b...), 32))
				o.Bytes(shared)
				o.Err(err)
			},
		},
		{
			Target: "encoding.base32-base64-hex",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				in := s.Str(0)
				for _, enc := range []*base32.Encoding{base32.StdEncoding, base32.HexEncoding, base32.StdEncoding.WithPadding(base32.NoPadding)} {
					d, err := enc.DecodeString(in)
					o.Bytes(d)
					o.Err(err)
					o.Str(enc.EncodeToString(s.Bytes(0)))
				}
				for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
					d, err := enc.DecodeString(in)
					o.Bytes(d)
					o.Err(err)
					o.Str(enc.EncodeToString(s.Bytes(0)))
				}
			},
		},
		{
			Target: "time.parse-format",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				in := strings.TrimSpace(s.Str(0))
				for _, layout := range []string{time.RFC3339Nano, time.RFC1123Z, time.DateTime, "2006-01-02", time.RFC822} {
					t, err := time.Parse(layout, in)
					o.Err(err)
					if err == nil {
						o.Int(t.Unix())
						o.Int(int64(t.Nanosecond()))
						o.Str(t.UTC().Format(time.RFC3339Nano))
						o.Int(int64(t.YearDay()))
					}
				}
				d, err := time.ParseDuration(in)
				o.Int(int64(d))
				o.Err(err)
				n, err := strconv.ParseInt(in, 10, 64)
				if err == nil {
					o.Str(time.Unix(n, 0).UTC().Format(time.RFC3339))
					o.Str(time.UnixMilli(n).UTC().Format(time.RFC3339Nano))
				}
			},
		},
	}
}
