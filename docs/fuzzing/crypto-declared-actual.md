# Declared versus actual cryptography (KCBOM-1)

Question: does the code use a cryptographic algorithm that the published inventory
(CBOM) and the post-quantum documents do not declare? `tools/cbomactual` answers it
by static analysis; this page says what it compares, how, and what it cannot see.

## What the CBOM lists

`GET /api/v1/compliance/crypto-inventory?format=cbom` and `keyorix crypto inventory
--format cbom` emit a CycloneDX 1.6 document (`internal/cryptoinventory/cbom.go`):
one `cryptographic-asset` component per asset plus shared `algorithm` components.
Assets are the keys and certificates the server holds or depends on (KEK by
provider, DEK, recovery-key verifier, TLS listener certificates, the HKDF-derived
HMAC keys, passkey public keys, OIDC issuer keys, backup encryption). Design note:
`docs/design-crypto-inventory.md`. The post-quantum position is
`docs/post-quantum-transport.md` (hybrid X25519MLKEM768 transport) and the risk score
in `internal/cryptoinventory/risk.go`.

## How it is produced

Generated, not hand-written, but from a hand-written declaration. `Inventory.CBOM`
renders the `Inventory` that `cryptoinventory.Build` assembles at request time. Two
kinds of algorithm name reach the document:

- **static**: string literals in `internal/cryptoinventory/inventory.go` assigned to an
  `Algorithm` field (`AES-256-GCM`, `HMAC-SHA256`, `SHA-256`, `PBKDF2-HMAC-SHA256`,
  `RSA-OAEP-256`, `ECDSA-P256`, `COSE ES256/RS256/EdDSA`, `RS256/ES256/PS256 family`).
  This is the only place a primitive is declared; nothing derives it from the code
  that actually calls the primitive, so a new primitive elsewhere is not in the CBOM
  unless somebody edits this file.
- **dynamic**: key and signature algorithm of a live certificate, read from the
  certificate (`cert.go`). It is bounded by whatever the operator installs, not by the
  code, so no static comparison can cover it.

The CBOM does not list protocol parameters (TLS versions, cipher suites), random-number
generation, or key-derivation helpers that are not an asset's own algorithm.

## What "used" means

A primitive is *used* when a non-test file **references** it: a call or value of a
package-level object of `crypto/*`, `golang.org/x/crypto/*`, `golang-jwt/jwt`,
`pquerna/otp`, resolved through `go/types` (so import aliases and dot-less renames are
followed), or a string literal that is itself an algorithm identifier (a JWT name, a
TLS suite name, an SMTP SASL mechanism). An import that is never referenced does not
count; a reference counts once per site. `_test.go` files are not loaded. Files under
`fuzz/`, `fuzzkit/`, `devtools/`, `scripts/`, `tools/` and a few test-support packages
are labelled `tooling`; their undeclared primitives are listed apart and do not fail
the oracle, weak ones always do.

## The tool

`go run ./tools/cbomactual [-refs] [-strict]` (offline, about 20 s on the whole tree).
It loads the module with `go/packages`, walks every non-test file and emits one row per
reference with file, enclosing function, symbol and normalised tokens (`-refs`).
Tokens are the coarse CBOM vocabulary in `tools/cbomactual/canon.go`: `AES`, `GCM`,
`SHA-256`, `HMAC`, `HKDF`, `P-256`, `X25519`, `ML-KEM-768`, `TLS1.3`, ... The same
`Canon` function normalises the declared strings, so both sides meet in one vocabulary.
Key sizes of symmetric ciphers are dropped (AES-128 and AES-256 are both `AES`).

Declared set = tokens of the inventory's `Algorithm` literals, plus rows in
`tools/cbomactual/declared-extra.tsv`: algorithms published in a document instead of
in the inventory code (token, document, marker text; a test requires the document to
contain the marker).

### Oracle

1. **UNDECLARED**: a token referenced in product code that is not declared.
2. **UNLISTED-WEAK**: a reference to MD5, SHA-1, DES, 3DES, RC4, NTLM, ECB, CBC (any
   use of `cipher.NewCBC*` or a CBC suite name), DSA, MD4, RIPEMD-160, TLS 1.0/1.1, or `rsa.GenerateKey`
   with a constant size below 2048, that has no row in
   `tools/cbomactual/weak-allow.d/*.tsv` (file, function, token, reason; the reason
   is mandatory; one fragment file per source file). Applies to product and tooling code alike.
3. **STALE-ALLOW**: an allowlist row that matches no reference.
4. **UNMAPPED**: a reference to a crypto package, or a `crypto.Hash` constant, that the
   tool cannot turn into a token (for example `crypto.BLAKE2b_256`,
   `x/crypto/curve25519`). It could be weak, so `-strict` exits 1 on it; the fix is a
   row in `tools/cbomactual/scan.go`, not an exemption. A hash or curve constant that
   Canon knows but the declared set lacks (`crypto.MD4`, `crypto.RIPEMD160`,
   `elliptic.P224()`, `x509.PEMCipherDES`) is reported as UNLISTED-WEAK or UNDECLARED
   like any other token.

### What it does NOT verify

- Dynamic names: certificate algorithms, JWT `alg` taken from a token, an operator's
  `tls.allowed_ciphers` list (the config key is read at run time; only the code's own
  constants and default list are seen).
- Anything outside Go: web client, SDKs, SQL text (`md5()` inside a Postgres query is not
  seen), shell scripts, vendored C, the database or proxy in front of the server.
- Library internals: `ssh`, `autocert`, `totp`, a TLS stack or a go-mail SASL client use
  primitives of their own that appear only as the one token for the library
  (`SSH`, `ACME`, `TOTP`) or not at all.
- Key sizes below the algorithm level (except RSA generation with a constant size),
  CBC without a MAC (every CBC reference is flagged, the pairing is not analysed), ECB
  by a bare `Block.Encrypt` loop (undetectable here), parameter choices, key lifetimes.
- Reachability: a reference in dead or build-tagged-out code counts as used.
- Whether a declared primitive is actually used (the reverse direction); only
  actual-minus-declared is computed.
- Type resolution for modules missing from the build cache: references into them are
  matched by import path and name only (rows say `(unresolved)`), and a package that
  fails to type-check can hide references that depend on its own types. `Load` returns
  the load-error count, the report header prints it and `-strict` exits 1 when it is
  not zero. Nested modules (`migrate/`)
  are not loaded by `./...`; run with `-root migrate` separately.
- Token coarseness: `HMAC` plus `SHA-256` declared does not prove `HMAC-SHA-512` is
  absent in a different place; only that both tokens are declared somewhere.

### Planted-defect proof

`tools/cbomactual/cbomactual_test.go` builds a tiny module: the clean variant is green
(a declared hash and cipher, an allowlisted MD5, a `_test.go` using RC4 that must not
count), the planted variant adds an undeclared SHA-512, a SHA-1, a 1024-bit RSA key and
a TLS 1.0 floor, a DSA call, `crypto.MD4`, `crypto.RIPEMD160`, `elliptic.P224()` and
`x509.PEMCipherDES`, and each must be reported; a planted `crypto.BLAKE2b_256` must come
back UNMAPPED.

On the real tree `-strict` still exits 1 (15 UNDECLARED product tokens, 2 UNLISTED-WEAK
SHA-1 references in `internal/fuzzutil/archdiff/probes/libs.go`, 4 UNMAPPED `x/crypto`
references in the same file), so it is not a CI gate yet. Disabling the undeclared check or the
allowlist check turns the planted test red.
