# Published-vector coverage of Keyorix's crypto primitives

This is the inventory behind the question "does a clean fuzz run on a crypto
harness mean clean code, or a weak oracle?". For every primitive Keyorix, or a
dependency pinned in `go.mod`, calls in non-test code, it states whether a
known-answer test (KAT) with published vectors guards it, which vectors, and where
they live. It complements `wycheproof-surface-map.md`, which explains how each
Wycheproof family maps onto a Keyorix function; this file is the per-primitive
status.

Rules for the inventory:

- Vectors come only from the repository or the Go module cache at the version pinned
  in `go.mod`. Nothing here was fetched, and no vector was written from memory.
- A primitive with no offline vector set is marked **needs vectors**. It is not
  marked covered because a fuzzer exercises it: a fuzzer with a self-computed
  oracle shows the code agrees with itself, not with the standard.
- **Wycheproof tests skip without vectors.** The Wycheproof JSON files are fetched
  by `scripts/wycheproof/fetch.sh` into a git-ignored directory. Default CI does not
  fetch them, so those tests skip there; they run, with `WYCHEPROOF_REQUIRE=1`, in
  the HEAVY oracle-health entries `wycheproof-planted-vectors` and
  `wycheproof-surfaces-vectors` (`scripts/fuzzing/oracle-health/entries.d/`). The
  status column says which kind of vectors each row relies on.

Status values:

| Status | Meaning |
|---|---|
| KAT (Wycheproof, fetched) | Wycheproof vectors, pinned commit in `internal/wycheproof/RULES.md`; run in the oracle-health lane, skipped elsewhere |
| KAT (inline) | published vectors compiled into a `_test.go` file; run in every CI lane |
| new in this change | KAT added by WYCH-REST-1 |
| needs vectors | no offline vector set in the repo or module cache; the vectors have to be pinned first |
| no non-test call | the primitive is not called by Keyorix code outside tests |

## Inventory

| Primitive | Keyorix call site | Vectors (source, file) | Status |
|---|---|---|---|
| AES-256-GCM (data encryption, key wrapping) | `internal/encryption/aead` wrapper | Wycheproof `aes_gcm_test.json`, `internal/wycheproof/aead_test.go` (`TestAEADKeyorixWrapper`, `TestAEADKeyorixEncryptOpensUnderStdlib`, `TestAEADKeyorixRejectsOtherKeySizes`, `FuzzWycheproofAEADOpen`) | KAT (Wycheproof, fetched) |
| AES-GCM `unwrapKey` | `internal/encryption` | Wycheproof AES-GCM, `internal/encryption/unwrapkey_wycheproof_test.go` (`TestWycheproofUnwrapKey`, planted `TestWycheproofUnwrapKeyPlanted`) | KAT (Wycheproof, fetched) |
| AES-GCM XML encryption | `github.com/crewjam/saml/xmlenc` (dependency; SAML assertion decryption), `internal/wycheproof/xmlenc_test.go` (`TestXMLEncAES128GCM`) | Wycheproof `aes_gcm_test.json` | KAT (Wycheproof, fetched) |
| Ed25519 verification (trust registry, bundles, licence) | `pkg/trust`, `pkg/bundleverify`, `pkg/licenseverify` | Wycheproof `ed25519_test.json`, `internal/wycheproof/ed25519_test.go` (`TestEd25519TrustRegistry`, `TestEd25519TrustRegistryScoping`, `FuzzWycheproofEd25519Verify`) | KAT (Wycheproof, fetched) |
| JWT ES256 / ES384 / ES512 | `internal/core/rules` verification | Wycheproof `ecdsa_secp{256r1_sha256,384r1_sha384,521r1_sha512}_p1363_test.json`, `internal/wycheproof/jwt_test.go` (`TestJWTES256`, `TestJWTES384`, `TestJWTES512`, `FuzzWycheproofJWTVerify`) | KAT (Wycheproof, fetched) |
| JWT RS256 / RS384 / RS512 | same | Wycheproof `rsa_signature_2048_{sha256,sha384,sha512}_test.json`, `jwt_test.go` (`TestJWTRS256`, `TestJWTRS384`, `TestJWTRS512`) | KAT (Wycheproof, fetched) |
| JWT PS256 / PS384 / PS512 | same | Wycheproof `rsa_pss_*_mgf1_*_test.json` (2048/sha256, 2048/sha384, 4096/sha512), `jwt_test.go` (`TestJWTPS256`, `TestJWTPS384`, `TestJWTPS512`) | KAT (Wycheproof, fetched) |
| JWK EC public point validation | `internal/core/rules/jwk.go` | Wycheproof `ecdh_secp{256,384,521}r1_ecpoint_test.json`, `internal/wycheproof/ecpoint_test.go` (`TestParseJWKECPoints`); planted `TestPlantedDefectsECPoint` | KAT (Wycheproof, fetched) |
| ML-KEM public key parse and encapsulation | `internal/pqwrap` (`pqwrap.go`, `keyset.go`) | Wycheproof `mlkem_{768,1024}_encaps_test.json`, `internal/pqwrap/encapskey_wycheproof_test.go` (`TestWycheproofPQWrapParsePublicKey`, planted `TestWycheproofPQWrapParsePublicKeyPlanted`) | KAT (Wycheproof, fetched) |
| PBKDF2-HMAC-SHA256 | `internal/crypto/password_provider.go`, `internal/encryption/encryption.go`, `internal/localca/rootkey.go` | Wycheproof PBKDF2, `internal/wycheproof/kdf_test.go` (`TestPBKDF2SHA256`) | KAT (Wycheproof, fetched) |
| HKDF-SHA256 | `internal/pqwrap`, `internal/crypto/tpm_blob.go`, `internal/encryption` (`kek_epoch.go`, `keymanager_lifecycle.go`), `internal/auditverify/backup_manifest_key.go` | Wycheproof HKDF, `kdf_test.go` (`TestHKDFSHA256`) | KAT (Wycheproof, fetched) |
| HMAC-SHA256 (library level) | stdlib `crypto/hmac` used by several packages | Wycheproof HMAC, `kdf_test.go` (`TestHMACSHA256`); comparison discipline `internal/wycheproof/maccompare_test.go` | KAT (Wycheproof, fetched) |
| TOTP / HOTP, SHA-1, 6 digits, 30 s, ±1 step | `validateTOTPStep` (`internal/core/mfa.go`, window in `internal/core/totpwindow/totpwindow.go`) | RFC 4226 Appendix D and RFC 6238 Appendix B (SHA-1 column), copied from `internal/libconformance/totp_mutation_fuzz_test.go`; `internal/core/totpwindow/published_vectors_test.go` | new in this change (KAT inline) |
| bcrypt password hashes | `kdfmeter.CompareHashAndPassword`, `internal/kdfmeter` | `golang.org/x/crypto/bcrypt` test file at the version pinned in `go.mod` (module cache); `internal/kdfmeter/bcrypt_published_vectors_test.go` | new in this change (KAT inline) |
| ECDSA P-256 DER signature verification | `cli/internal/sigverify` | Wycheproof `ecdsa_secp256r1_sha256_test.json` (surface 6 in `wycheproof-surface-map.md`); not in the pinned set, `cli` is a separate module | needs vectors |
| RSA-OAEP decryption | `cli/cmd/secret_export_encrypt.go` (`decryptExport`) | Wycheproof `rsa_oaep_*` (surface 10); not in the pinned set | needs vectors |
| PKCS#7 / CMS and RFC 3161 timestamp verification | `github.com/digitorus/pkcs7`, `github.com/digitorus/timestamp` (pinned in `go.mod`) | none in the repo; the dependencies' own test data is not vendored | needs vectors |
| HMAC-SHA256 audit seals, checkpoints, retention anchors | `internal/auditverify`, `internal/core/audit_seal.go` | RFC 4231 is not in the repo; the HMAC primitive itself is covered above | needs vectors (application level) |
| age encryption (recovery key to a recipient) | `server/admin/recovery_key_encrypt.go`: `age.ParseX25519Recipient`, `age.ParseHybridRecipient`, `age.Encrypt`; no non-test call to `age.Decrypt` | none offline; encrypt-only, so no Wycheproof family applies | no family fits (see surface map) |
| SAML signature, WebAuthn attestation, X.509 chain | `internal/saml`, `internal/webauthnrp`, `internal/servercert` | no Wycheproof family applies (see the "no family fits" table in the surface map) | no family fits |

## Before and after this change

| Primitive | Before | After |
|---|---|---|
| TOTP / HOTP | differential fuzz against an in-file reference only; the published RFC values were in `internal/libconformance` and ran through a library, not through `validateTOTPStep` | KAT through `validateTOTPStep` plus a fuzz target that mutates the vectors |
| bcrypt (`kdfmeter`) | cost-ceiling tests with a freshly generated hash; no known-answer test | KAT on published hashes through `kdfmeter.CompareHashAndPassword` plus a fuzz target |
| Everything else in the table | unchanged | unchanged |

## Vectors still missing

1. `ecdsa_secp256r1_sha256_test.json` for `cli/internal/sigverify`. The fetch
   script and `SHA256SUMS` in `internal/wycheproof/wvec` need the file added to the
   pinned set, and the `cli` module needs a way to read it.
2. `rsa_oaep_*` for `decryptExport` in `cli/cmd`.
3. A published PKCS#7 / RFC 3161 vector set for the digitorus paths.
4. RFC 4231 HMAC vectors for the audit seal code, if an application-level KAT is wanted
   beyond the library-level HMAC suite.

## What the new oracles do not cover

- TOTP: the SHA-256 and SHA-512 columns of RFC 6238 (Keyorix is SHA-1 only), secret
  decoding tolerance and the FIPS refusal path.
- bcrypt: `GenerateFromPassword` output (random salt, no known answer) and passwords
  containing NUL, which are outside the vector set.

## Planted-defect proof

Each new oracle has a `_planted_test.go` file with loosened wrappers that must make
the oracle fail while the control stays green: TOTP (wider window, last digit
ignored, prefix accepted, returned step is the clock step) and bcrypt (key
truncated to 56 bytes, first byte only, refused hash treated as a match).
