- **INV-LIBCONF-pkcs7-cost-oracles** Six digitorus/pkcs7 operations that had only
  crash/logic oracles now carry a COST oracle: `(*PKCS7).VerifyWithOpts` (the call
  `internal/notary/notary.go` makes on TSA-reply bytes), `(*PKCS7).Decrypt`,
  `(*PKCS7).DecryptUsingPSK`, `Encrypt`, `EncryptUsingPSK` and the
  `NewSignedData`+`AddSignerChain`+`AddCertificate`+`Finish` pipeline. Each target runs two
  oracles on a well-formed, library-built input whose content length and certificate /
  signed-attribute / recipient count are fuzzed: (1) SHAPE (`boundedwork`): the operation on
  variants scaled x1,x2,x4,x8 (all dimensions together, and the counts alone with the content
  held fixed) must not grow process CPU or allocation by more than 3x per input doubling
  (above the boundedwork floors); (2) VECTOR (`resguard`): one `Probe.Measure` per input,
  judged against a budget calibrated from a measured run of the unchanged library
  (`testdata/resguard-pkcs7-*-cost.json`, regenerated with `RESGUARD_CALIBRATE=1`):
  `alloc_bytes`/`mallocs` under the absolute ceiling (4x the p99 of a corpus that contains the
  largest admitted input), and no file, directory, dial, network byte or goroutine that
  outlives the call (every meter the calibration measured at zero must stay zero).
  Classes covered: allocation and CPU time super-linear in content/count, absolute allocation
  amplification of an input at least as large as the biggest calibrated one, extra file, extra
  dial, leaked goroutine. Classes NOT covered: hostile ASN.1 shapes (the `Parse` targets own
  that), hangs (no `fuzzutil.Guard` inside the measured window; the crash/hang targets judge
  them), amplification on an input much smaller than the largest calibrated one (below the
  absolute ceiling; only the shape arm sees a super-linear form of it), RSA/PSS/DSA signers,
  ML-KEM recipients, non-default content algorithms, chain-building cost on adversarial
  intermediates, and the result's correctness. The measured call includes `Parse` for the
  consumer operations. Why: `Parse` alone had bounded-work targets; the BER amplification
  DoS and the yaml duplicate-key quadratic show that a cost defect is invisible to a
  crash/logic oracle. Red/green proof: `TestPositiveControl_<Name>` plants a quadratic CPU loop,
  a quadratic allocation, a 64x allocation, a leaked goroutine, an extra file and an extra dial
  through a wrapper and requires the matching oracle to fire; `TestPositiveControlCount_<Name>`
  does the same for the count dimension alone; `TestRealLibraryQuiet_<Name>` requires both
  oracles to stay silent on the unchanged library; `TestPKCS7CostFixturesAccept_<Name>`
  requires the scaled inputs to take the success path. The kill rate against real cost
  mutants of the library is NOT measured by these tests. Guard:
  `FuzzPKCS7VerifyWithOptsCost`, `FuzzPKCS7DecryptCost`, `FuzzPKCS7DecryptUsingPSKCost`,
  `FuzzPKCS7EncryptCost`, `FuzzPKCS7EncryptUsingPSKCost`, `FuzzPKCS7SignedDataFinishCost`
  (`internal/libconformance`).
