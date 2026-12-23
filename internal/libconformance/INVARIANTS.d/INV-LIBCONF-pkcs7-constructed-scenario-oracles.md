- **INV-LIBCONF-pkcs7-constructed-scenario-oracles** Every pkcs7 fuzz target in
  `internal/libconformance` (Verify*, Decrypt, DecryptUsingPSK, Encrypt,
  EncryptUsingPSK, Sign/SignWithChain/SignWithoutAttr, GetOnlySigner,
  UnmarshalSignedAttribute, DegenerateCertificate) takes extra `uint8` arguments;
  the original "never panic, never hang" and differential oracles run on every
  input (a scenario never returns early, so they keep the whole fuzz budget), and
  a non-zero value additionally selects a CONSTRUCTED scenario whose expected outcome (accept/reject, error
  kind, plaintext, DER structure, signed attributes) is computed from the
  scenario facts by plain comparisons, never by calling the library under test.
  Each oracle is separated from the library call through a small `...Impl`
  function type, and every Fuzz function has a `TestPositiveControl_*` that
  plants known bugs and fails if one is not caught or if the oracle fires on the
  real library.  Why: the original targets only asserted robustness and
  killed few logic mutants; a seed-only replay of hand-applied mutants went from
  4 to 20 of 20 (VerifyWithOpts), 0 to 20 of 20 (Decrypt), 4 to 20 of 20 (Encrypt).
  NOT verified: confidentiality, interoperability with other CMS implementations,
  RSA-OAEP, the content-type attribute, CRLs, name constraints, error text.
  Deliberately NOT asserted (documented properties of the third-party library,
  so the suite stays green on the pinned version): `Encrypt` with a nil recipient
  certificate panics (such inputs are not generated), the padding helper writes
  into the spare capacity of the caller's slice (the oracles use exact-capacity
  copies), and an AES-128-GCM label is accepted with a 32-byte PSK (any AES key
  size is accepted for GCM), and `DegenerateCertificate` can wrap a sequence
  that `crypto/x509.ParseCertificates` accepts into a message its own `Parse`
  rejects (ber2der "BER tag length is more than available data"; "a valid
  sequence Parses back" is asserted only for the harness-built inputs, the
  fuzzer reproducer is kept as a seed under `testdata/fuzz`).  Tests that set the process-wide
  `ContentEncryptionAlgorithm` serialize on one mutex.  Guard:
  `TestPositiveControl_*` in `internal/libconformance`.
