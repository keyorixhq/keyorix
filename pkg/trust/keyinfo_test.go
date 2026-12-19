package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// rfc8032Test1Pub is the public key of RFC 8032 section 7.1 TEST 1 (no private key is used).
const rfc8032Test1Pub = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="

// TestFingerprint_IsSHA256OfRawKey pins the one fingerprint definition: SHA-256 of the raw 32
// bytes, lowercase hex. The expected value was computed independently with
// `printf '%s' <base64> | base64 -d | shasum -a 256`, the command the custody doc gives.
func TestFingerprint_IsSHA256OfRawKey(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(rfc8032Test1Pub)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(raw)
	const want = "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9"
	if got := Fingerprint(pub); got != want {
		t.Fatalf("Fingerprint = %s, want %s", got, want)
	}
	sum := sha256.Sum256(raw)
	if Fingerprint(pub) != hex.EncodeToString(sum[:]) {
		t.Fatal("Fingerprint is not the SHA-256 of the raw key")
	}
	if got := FingerprintShort(pub); got != "21fe 31df a154 a261 626b f854 046f d227" {
		t.Fatalf("FingerprintShort = %q", got)
	}
	if !strings.HasPrefix(want, strings.ReplaceAll(FingerprintShort(pub), " ", "")) {
		t.Fatal("the paper form is not a prefix of the full form")
	}
}

func TestCheckKeyID(t *testing.T) {
	for _, ok := range []string{"update-2026", "license-2026b", "O", "a.b_c-d", strings.Repeat("u", 64)} {
		if err := CheckKeyID(ok); err != nil {
			t.Errorf("CheckKeyID(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", ".update", "-update", "../update", "a/b", "upd ate", "updаte-2026" /* Cyrillic а */, "upd=x", "upd@x", strings.Repeat("u", 65)} {
		if err := CheckKeyID(bad); err == nil {
			t.Errorf("CheckKeyID(%q) = nil, want an error", bad)
		}
	}
}

func TestParseValidUntil(t *testing.T) {
	d, err := ParseValidUntil("2028-06-30")
	if err != nil || !d.Equal(time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("ParseValidUntil = %v, %v", d, err)
	}
	for _, bad := range []string{"", "2028-6-30", "2028-02-30", "30.06.2028", "2028-06-30T00:00:00Z", " 2028-06-30"} {
		if _, err := ParseValidUntil(bad); err == nil {
			t.Errorf("ParseValidUntil(%q) = nil error", bad)
		}
	}
}

func testPub(t *testing.T, seed byte) ed25519.PublicKey {
	t.Helper()
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey)
}

// TestKeys_ValidUntilAndExpiredAgreeWithVerify: Keys reports the date from the key list and
// Expired flips at the same instant Verify starts refusing the key.
func TestKeys_ValidUntilAndExpiredAgreeWithVerify(t *testing.T) {
	r := NewRegistry()
	until := time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)
	if err := r.add(PurposeUpdate, "upd-b", testPub(t, 1), until.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	if err := r.Add(PurposeUpdate, "upd-a", testPub(t, 2)); err != nil {
		t.Fatal(err)
	}
	keys := r.Keys(PurposeUpdate)
	if len(keys) != 2 || keys[0].KeyID != "upd-a" || keys[1].KeyID != "upd-b" {
		t.Fatalf("Keys = %+v", keys)
	}
	if !keys[0].ValidUntil.IsZero() || !keys[1].ValidUntil.Equal(until) {
		t.Fatalf("ValidUntil = %v / %v", keys[0].ValidUntil, keys[1].ValidUntil)
	}
	if got := keys[1].SpecLine(); got != "upd-b="+EncodePublicKeyBase64(testPub(t, 1))+"@2027-06-30" {
		t.Fatalf("SpecLine = %q", got)
	}
	if len(r.Keys(PurposeLicense)) != 0 {
		t.Fatal("license keys listed for an update-only registry")
	}
	for _, now := range []time.Time{
		time.Date(2027, 6, 30, 23, 59, 59, 0, time.UTC),
		time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 7, 1, 1, 0, 0, 0, time.FixedZone("CEST", 2*3600)), // 23:00 UTC on 06-30
	} {
		r.now = func() time.Time { return now }
		refused := errors.Is(r.Verify(PurposeUpdate, "upd-b", []byte("m"), make([]byte, ed25519.SignatureSize)), ErrKeyExpired)
		if keys[1].Expired(now) != refused {
			t.Errorf("at %v: Expired = %v, Verify refuses as expired = %v", now, keys[1].Expired(now), refused)
		}
	}
	if keys[0].Expired(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("a key without a validity end reported expired")
	}
}

func TestParseKeyFile(t *testing.T) {
	k1 := EncodePublicKeyBase64(testPub(t, 1))
	k2 := EncodePublicKeyBase64(testPub(t, 2))
	file := "# Keyorix release trust anchor (update bundles): PUBLIC key only\r\n" +
		"\n" +
		"update-2026=" + k1 + "@2028-06-30\r\n" +
		"  update-2027=" + k2 + "\t # standby\n"
	keys, err := ParseKeyFile(PurposeUpdate, []byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].KeyID != "update-2026" || keys[0].Line != 3 || keys[1].KeyID != "update-2027" || keys[1].Line != 4 {
		t.Fatalf("keys = %+v", keys)
	}
	if keys[0].SpecLine() != "update-2026="+k1+"@2028-06-30" || !keys[1].ValidUntil.IsZero() || keys[1].Purpose != PurposeUpdate {
		t.Fatalf("keys = %+v", keys)
	}
	if keys, err := ParseKeyFile(PurposeLicense, []byte("# nothing yet\n")); err != nil || len(keys) != 0 {
		t.Fatalf("comment-only file = %v, %v", keys, err)
	}

	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for name, tc := range map[string]struct{ file, want string }{
		"bad base64":       {"a=" + k1 + "\nb=!!!!\n", "line 2:"},
		"short key":        {"a=AAAA\n", "line 1: trust: key \"a\": bad size"},
		"two keys on line": {"a=" + k1 + ",b=" + k2 + "\n", "line 1: a comma"},
		"bad date":         {"a=" + k1 + "@2028-02-30\n", "line 1: trust: key \"a\": bad validity end"},
		"bad key-id":       {"../a=" + k1 + "\n", "line 1: trust: bad key-id"},
		"duplicate key-id": {"a=" + k1 + "\n\na=" + k2 + "\n", "line 3: trust: duplicate or look-alike key-id"},
		"blanks around =":  {"a = " + k1 + "\n", "line 1:"},
		"same key twice":   {"a=" + k1 + "\nb=" + k1 + "\n", "line 2: trust: public key is already trusted under another key-id"},
		"all-zero key":     {"a=" + zero + "\n", "line 1: trust: not a usable Ed25519 public key"},
		"no key-id":        {"=" + k1 + "\n", "line 1: trust: bad key spec"},
	} {
		if _, err := ParseKeyFile(PurposeUpdate, []byte(tc.file)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, tc.want)
		}
	}
}

// TestParseKeyFile_SameVerdictAsTheBinary runs testdata/keyfile-cases.tsv (the table the
// release gate and DefaultRegistry share) through ParseKeyFile: `keyorix trust list <file>`
// accepts exactly what a binary built from the file accepts (the table's binary column), and a
// refusal names the line the gate names.
func TestParseKeyFile_SameVerdictAsTheBinary(t *testing.T) {
	src, err := os.ReadFile("testdata/keyfile-cases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	const (
		k1 = "Qh6rqC0ZqVUOgsUpeVKCZYBhqmvZT9XaJIwYMg9i0KM="
		k2 = "hvTHmT3rTVvwQiB3TNLGCZNTZo1M8M38DUzUIxbVHzk="
	)
	n := 0
	for i, line := range strings.Split(string(src), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 5 {
			t.Fatalf("line %d: %d columns, want 5", i+1, len(f))
		}
		body, err := strconv.Unquote(f[4])
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		body = strings.NewReplacer("{K1}", k1, "{K2}", k2).Replace(body)
		name, want, gateText := f[0], f[2], f[3]
		n++
		t.Run(name, func(t *testing.T) {
			keys, err := ParseKeyFile(PurposeUpdate, []byte(body))
			got := map[bool]string{true: "ok", false: "refuse"}[err == nil]
			if got != want {
				t.Fatalf("ParseKeyFile: %s, want %s (err %v)", got, want, err)
			}
			if err != nil {
				if lineRef, ok := strings.CutPrefix(gateText, "update.pub "); ok && !strings.HasPrefix(err.Error(), lineRef) {
					t.Fatalf("err %q does not name %q as the gate does", err, lineRef)
				}
				return
			}
			if len(keys) == 0 {
				t.Fatal("accepted file listed no key")
			}
		})
	}
	if n == 0 {
		t.Fatal("no cases in testdata/keyfile-cases.tsv")
	}
}
