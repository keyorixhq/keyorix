package main

import (
	"regexp"
	"sort"
	"strings"
)

// Canon maps an algorithm identifier or free-form algorithm label to the
// coarse vocabulary this tool compares in: one token per primitive, parameter
// or mode (AES, GCM, SHA-256, P-256, ML-KEM-768, TLS1.3, ...). Key sizes of
// symmetric ciphers are dropped on purpose: "AES-256-GCM" and aes.NewCipher
// meet at AES + GCM. It is deliberately coarse, see
// docs/fuzzing/crypto-declared-actual.md for what that does not distinguish.
func Canon(s string) []string {
	u := strings.ToUpper(strings.TrimSpace(s))
	if u == "" {
		return nil
	}
	if m := jwtAlg.FindStringSubmatch(u); m != nil {
		return jwtTokens(m[1], m[2])
	}
	if u == "EDDSA" {
		return []string{"Ed25519"}
	}
	got := map[string]bool{}
	add := func(t string) { got[t] = true }
	// Triple DES first so that the bare DES rule does not also fire.
	u = tripleDES.ReplaceAllStringFunc(u, func(string) string { add("3DES"); return " " })
	u = oaepHash.ReplaceAllStringFunc(u, func(m string) string {
		add("SHA-" + oaepHash.FindStringSubmatch(m)[1])
		return " OAEP "
	})
	u = sha3.ReplaceAllStringFunc(u, func(m string) string { add("SHA3-" + sha3.FindStringSubmatch(m)[1]); return " " })
	u = sha2.ReplaceAllStringFunc(u, func(m string) string { add("SHA-" + sha2.FindStringSubmatch(m)[1]); return " " })
	u = sha1.ReplaceAllStringFunc(u, func(m string) string { add("SHA-1"); return string(m[len(m)-1]) })
	u = mlkem.ReplaceAllStringFunc(u, func(m string) string { add("ML-KEM-" + mlkem.FindStringSubmatch(m)[1]); return " " })
	u = mldsa.ReplaceAllStringFunc(u, func(m string) string { add("ML-DSA-" + mldsa.FindStringSubmatch(m)[1]); return " " })
	u = curve.ReplaceAllStringFunc(u, func(m string) string { add("P-" + curve.FindStringSubmatch(m)[1]); return " " })
	for _, r := range simple {
		if r.re.MatchString(u) {
			add(r.tok)
		}
	}
	out := make([]string, 0, len(got))
	for t := range got {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func jwtTokens(fam, bits string) []string {
	h := "SHA-" + bits
	switch fam {
	case "HS":
		return []string{"HMAC", h}
	case "RS":
		return []string{"PKCS1v15", "RSA", h}
	case "PS":
		return []string{"PSS", "RSA", h}
	}
	c := map[string]string{"256": "P-256", "384": "P-384", "512": "P-521"}[bits]
	return []string{"ECDSA", c, h}
}

var (
	jwtAlg    = regexp.MustCompile(`^(HS|RS|ES|PS)(256|384|512)$`)
	tripleDES = regexp.MustCompile(`3DES|TRIPLE-?DES|DES-?EDE3?`)
	oaepHash  = regexp.MustCompile(`OAEP-?(224|256|384|512)`)
	sha3      = regexp.MustCompile(`SHA-?3-?(224|256|384|512)`)
	sha2      = regexp.MustCompile(`SHA-?(224|256|384|512)`)
	sha1      = regexp.MustCompile(`SHA-?1([^0-9]|$)`)
	mlkem     = regexp.MustCompile(`ML-?KEM-?(512|768|1024)`)
	mldsa     = regexp.MustCompile(`ML-?DSA-?(44|65|87)`)
	curve     = regexp.MustCompile(`(?:SEC)?P-?(224|256|384|521)`)
)

var simple = []struct {
	re  *regexp.Regexp
	tok string
}{
	{regexp.MustCompile(`MD5`), "MD5"},
	{regexp.MustCompile(`(^|[^A-Z0-9])MD4($|[^A-Z0-9])`), "MD4"},
	{regexp.MustCompile(`RIPEMD-?160`), "RIPEMD160"},
	{regexp.MustCompile(`(^|[^A-Z0-9])DES($|[^A-Z0-9])`), "DES"},
	{regexp.MustCompile(`RC4`), "RC4"},
	{regexp.MustCompile(`(^|[^A-Z])NTLM($|[^A-Z])`), "NTLM"},
	{regexp.MustCompile(`AES`), "AES"},
	{regexp.MustCompile(`GCM`), "GCM"},
	{regexp.MustCompile(`CBC`), "CBC"},
	{regexp.MustCompile(`(^|[^A-Z0-9])ECB($|[^A-Z0-9])`), "ECB"},
	{regexp.MustCompile(`CTR`), "CTR"},
	{regexp.MustCompile(`CHACHA20`), "ChaCha20-Poly1305"},
	{regexp.MustCompile(`RSA`), "RSA"},
	{regexp.MustCompile(`OAEP`), "OAEP"},
	{regexp.MustCompile(`PSS`), "PSS"},
	{regexp.MustCompile(`PKCS-?1`), "PKCS1v15"},
	{regexp.MustCompile(`ECDSA`), "ECDSA"},
	{regexp.MustCompile(`ECDH`), "ECDH"},
	{regexp.MustCompile(`(^|[^A-Z])DHE`), "DHE"},
	{regexp.MustCompile(`ED25519|PUREED25519`), "Ed25519"},
	{regexp.MustCompile(`X25519`), "X25519"},
	{regexp.MustCompile(`HMAC`), "HMAC"},
	{regexp.MustCompile(`HKDF`), "HKDF"},
	{regexp.MustCompile(`PBKDF2`), "PBKDF2"},
	{regexp.MustCompile(`BCRYPT`), "bcrypt"},
	{regexp.MustCompile(`SCRYPT`), "scrypt"},
	{regexp.MustCompile(`ARGON2`), "Argon2"},
	{regexp.MustCompile(`(^|[^A-Z])DSA($|[^A-Z]|WITH)`), "DSA"},
	{regexp.MustCompile(`VERSIONTLS13|TLS-?1\.3`), "TLS1.3"},
	{regexp.MustCompile(`VERSIONTLS12|TLS-?1\.2`), "TLS1.2"},
	{regexp.MustCompile(`VERSIONTLS11|TLS-?1\.1`), "TLS1.1"},
	{regexp.MustCompile(`VERSIONTLS10|TLS-?1\.0|VERSIONSSL30`), "TLS1.0"},
}

// weakTokens are the primitives that need an allowlist row. SHA-1 and RSA
// below 2048 bits are decided by the callers (a literal SHA-1 mention, a
// constant key size), the rest are token matches.
var weakTokens = map[string]string{
	"MD5": "MD5", "SHA-1": "SHA-1", "DES": "DES", "3DES": "3DES", "RC4": "RC4",
	"ECB": "ECB", "CBC": "CBC", "NTLM": "NTLM", "DSA": "DSA", "TLS1.0": "TLS1.0", "TLS1.1": "TLS1.1",
	"RSA<2048": "RSA<2048", "MD4": "MD4", "RIPEMD160": "RIPEMD160", "Blowfish": "Blowfish", "CAST5": "CAST5",
}

// tlsSuite converts a crypto/tls cipher-suite constant name to tokens. A
// trailing bare _SHA in a TLS_ name is the SHA-1 HMAC of the CBC suites.
func tlsSuite(name string) []string {
	t := Canon(name)
	if strings.HasPrefix(name, "TLS_") && strings.HasSuffix(name, "_SHA") {
		t = append(t, "SHA-1")
		sort.Strings(t)
	}
	return t
}
