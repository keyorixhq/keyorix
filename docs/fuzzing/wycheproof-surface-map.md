# Wycheproof surface map

Where Keyorix itself decides accept or reject on cryptographic input, which
Wycheproof family fits, and which test runs it. The vectors are C2SP/wycheproof
`testvectors_v1`, pinned by commit and per-file SHA-256 in
`internal/wycheproof/wvec/SHA256SUMS` (fetched by `scripts/wycheproof/fetch.sh`,
never committed). The result semantics are in `internal/wycheproof/RULES.md`.

"Wrapper" means Keyorix adds policy on top of the primitive (lengths, labels,
key-id lookup, curve checks, allowed algorithms). "Direct" means Keyorix calls
the primitive with the caller's bytes and adds nothing: the vectors then
exercise the standard library or a third-party package, and the test says so.

The map was built by reading every non-test call of the primitives listed in
the last section on `origin/main`; a new call site that is not in the table is
a gap in this map.

## Surfaces with a Keyorix decision

| # | Surface (package, function) | Primitive | Family | Wrapper or direct | Test |
|---|---|---|---|---|---|
| 1 | `internal/encryption/aead` `Decrypt`, `DecryptWithAAD` (secret values, chunked secrets) | AES-GCM | `aes_gcm` | wrapper: 256-bit key only, nonce carried separately and must be 12 bytes, algorithm label, wiped-DEK refusal | `TestAEADKeyorixWrapper`, `TestAEADKeyorixRejectsOtherKeySizes` (existing) |
| 2 | `internal/encryption` `unwrapKey` (wrapped DEK file, KEK-wrapped DEK) | AES-GCM, random-nonce prefix | `aes_gcm` | wrapper: 256-bit KEK pinned, 128/192-bit KEK counted either way (not pinned by the function), nonce is the 12-byte prefix, minimum length | `TestWycheproofUnwrapKey` (this PR) |
| 3 | `pkg/trust` `KeyRegistry.Verify` (update bundles via `pkg/bundleverify`, licences via `pkg/licenseverify`) | Ed25519 | `ed25519` | wrapper: key-id and purpose lookup, validity end, small-order and non-canonical public keys refused at `Add` | `TestEd25519TrustRegistry`, `TestEd25519TrustRegistryScoping` (existing) |
| 4 | JWT verification: `rules.ParseJWK` plus golang-jwt, `WithValidMethods` in `internal/oidcverify/oidc.go` and `internal/core/sso.go` (nine methods) | ECDSA P1363, RSA PKCS#1 v1.5, RSA-PSS | `ecdsa_*_p1363`, `rsa_signature_*`, `rsa_pss_*` | key parse is a wrapper (modulus range, exponent, curve, point on curve); signature check is direct (golang-jwt) | ES256, ES384, RS256, PS256 existing; ES512, RS384, RS512, PS384, PS512: `TestJWTES512`, `TestJWTRS384`, `TestJWTRS512`, `TestJWTPS384`, `TestJWTPS512` (this PR; PS512 runs the 4096-bit key file because the corpus has no 2048-bit SHA-512 PSS file) |
| 5 | `internal/core/rules` `ParseJWK`, EC branch (IdP JWKS keys) | point validation | `ecdh_secp{256,384,521}r1_ecpoint` (public points, valid and invalid) | wrapper: explicit coordinate bound, then `ecdsa.ParseUncompressedPublicKey` | `TestParseJWKECPoints` (this PR) |
| 6 | `cli/internal/sigverify` `checkArtifact` (Sigstore bundle signature over the artifact digest) | ECDSA P-256, ASN.1 DER | `ecdsa_secp256r1_sha256` | wrapper: key must be P-256, digest algorithm must be SHA2_256 and match the file; `ecdsa.VerifyASN1` is direct | not covered: leftover. `cli/` is reserved for another session while this oracle is built; the test is a new file in `cli/internal/sigverify` feeding `ecdsa_secp256r1_sha256_test.json` (not pinned yet) through `checkArtifact` |
| 7 | `internal/pqwrap` `ParsePublicKey` (hybrid X25519 + ML-KEM recipient key) | ML-KEM encapsulation-key check | `mlkem_{768,1024}_encaps` (modulus-overflow keys) | wrapper: suite header, exact length, then the stdlib key check | `TestWycheproofPQWrapParsePublicKey` (this PR) |
| 8 | `internal/encryption` `GenerateKEK`, `internal/crypto` `PasswordKeyProvider.KEK` | PBKDF2-HMAC-SHA256, 32-byte output | `pbkdf2_hmacsha256` | wrapper: fixed hash and length, salt read from a 32-byte file | `TestPBKDF2SHA256` (existing, `GenerateKEK`); the provider path adds a salt-file read and is not fed vectors (salt must be 32 bytes) |
| 9 | HKDF-SHA256 call shapes (`hkdf.Key`, `hkdf.New`) | HKDF | `hkdf_sha256` | library level only: every Keyorix call fixes salt and info to labels (`auditverify`, `encryption`, `pqwrap`, `crypto/tpm_blob.go`), so no Keyorix function takes arbitrary salt and info | `TestHKDFSHA256` (existing, same call shape) |
| 10 | `cli/cmd` `decryptExport` (`secret export --encrypt` envelopes) | RSA-OAEP SHA-256 with an empty label, then AES-GCM | `rsa_oaep_{2048,3072,4096}_sha256_mgf1sha256` | wrapper: envelope format, key parse (PKCS#1 then PKCS#8), AES key length, nonce length | not covered: leftover, same reason as surface 6; it would feed `rsa_oaep_2048_sha256_mgf1sha256_test.json` (not pinned yet) through `decryptExport` |
| 11 | crewjam/saml `xmlenc` AES128GCM (assertion decryption inside `internal/saml`) | AES-GCM | `aes_gcm` | direct (third-party package) | `TestXMLEncAES128GCM` (existing) |

## Present in the repo, no Wycheproof family fits

| Surface | Why no vector can be fed |
|---|---|
| Audit checkpoints, seals, key transitions, retention anchors, evidence signatures, backup manifests (`internal/auditverify`, `internal/core/audit_*`, `internal/backupfmt/manifest_sign.go`): HMAC-SHA256 with a KEK-derived key | The MAC is over a canonical serialisation Keyorix builds, never over a caller-chosen message, and the key is derived by HKDF with a fixed label. `hmac_sha256` is run at library level by `TestHMACSHA256`; `TestMACComparisonsAreConstantTime` covers the comparison. |
| Update bundle manifest and licence token payloads | The signed bytes are JSON that must parse; an arbitrary vector message is rejected before the signature is looked at. The Ed25519 decision itself is surface 3. |
| SAML response signatures (`internal/saml`, crewjam/saml + goxmldsig) | XML-DSig signs a canonicalised document; vectors are over raw messages. Keyorix adds only error sanitising and a panic guard. |
| RFC 3161 receipts (`internal/notary`, digitorus/pkcs7) | PKCS#7 SignedData chain and EKU checks are the library's; the Keyorix part (hash algorithm, imprint binding, single signer) has no Wycheproof family. |
| WebAuthn attestation (`internal/webauthnrp`) | Keyorix only checks that the declared alg matches the x5c key type; the signature check is in the library. |
| age recipients (`server/admin/recovery_key_encrypt.go`) | Encrypt side only (`age.Encrypt`, recipient parsing from bech32); Keyorix never decrypts age data. X25519 and ChaCha20-Poly1305 run inside the age library. |
| `internal/localca` root-key export (PBKDF2 + AES-GCM with the header as AAD) | The key is derived inside `aeadFor` from a passphrase and cannot be injected; PBKDF2 and AES-GCM are covered through surfaces 2 and 8. |
| X.509 certificate parsing (`x509.ParseCertificate` in `servercert`, `acmecert`, `localca`, `cryptoinventory`, `sigverify`) | Wycheproof has no certificate corpus. Public-key DER parsing is reached through `ParsePKIXPublicKey` in `sigverify` (surface 6 feeds keys through it). |
| X25519 inside `pqwrap` `Unwrap` | The ephemeral point is combined with an ML-KEM secret and a fixed label; a low-order point is refused by `crypto/ecdh` (zero output), not by Keyorix code. |
| ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-CCM, AES-CBC, RSA key transport other than OAEP, DSA, ECDSA on other curves, EdDSA 448, ECDH key agreement | No non-test call in the repository. |
| Chunked AEAD (`aead.DecryptChunked`) | Keyorix's own framing (stream id, index and total bound into AAD); `c2sp_chunked_encryption_*` is a different format. The per-chunk AEAD is surface 1. |

## Primitive call sites used to build the map

`ed25519.Verify`, `ecdsa.Verify`/`VerifyASN1`, `rsa.Verify*`, `rsa.EncryptOAEP`/`DecryptOAEP`,
`aes.NewCipher`, `cipher.NewGCM`/`NewGCMWithRandomNonce`, `hkdf.*`, `pbkdf2.Key`,
`hmac.New`, `ecdh.*`, `mlkem.*`, `age.*`, `pkcs7.*`, golang-jwt `Parse`, and the
`x509.Parse*` functions, over non-test Go files outside `scripts/`, `fuzz/` and test
helper packages (`fuzzkit/jwtdiff` and `internal/acmecert/acmefake` are test servers
and are not surfaces).
