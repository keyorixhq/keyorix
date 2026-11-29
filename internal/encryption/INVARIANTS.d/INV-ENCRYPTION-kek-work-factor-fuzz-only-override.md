- **INV-ENCRYPTION-kek-work-factor-fuzz-only-override** Every KEK derivation (`deriveKEK`,
  `rotateKEKPassphrase`, `GenerateKEK` with iterations 0, `crypto.PasswordKeyProvider.KEK`)
  uses `crypto.KEKIterations()`, which is `crypto.PBKDF2Iterations` (600000) in every binary
  except a go test binary built with the fuzz-only fast-KDF build tag. A non-test binary built
  with that tag panics in `init` before `main` runs, so it can never persist a DEK wrapped at
  the fuzz work factor. Why: #4839 (the tag alone lowered every derivation in any binary).
  Guard: `internal/crypto/kdf_fuzz_fast_guard_test.go`: `TestFastKDFTagRefusesNonTestBinary`
  (builds a tagged and an untagged probe), `TestFastKDFTagIsConfinedToFuzzTooling` (no tracked
  release file names the tag), `TestKEKIterationsIsAssignedOnlyByTheFuzzFile` and
  `TestKEKIterationsIsProductionWorkFactor`. **Not covered**: a binary whose own code poses as
  a test binary (`testing.MainStart`), and writes through `//go:linkname`, `unsafe` or reflection.
<!-- section: Key derivation / domain separation -->
