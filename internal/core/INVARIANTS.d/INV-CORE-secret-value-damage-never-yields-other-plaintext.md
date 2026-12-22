- **INV-CORE-secret-value-damage-never-yields-other-plaintext** After any single-cell
  damage (bit flip, truncate, extend, or swap with another row's valid value) to a stored
  secret-value ciphertext, to the three columns that feed its AAD (`secret_versions.version_number`,
  `secret_versions.secret_node_id`, `secret_nodes.project_id`), or to a ciphertext sealed under
  another key with the row's own AAD, every read path returns the original plaintext or an error,
  never other plaintext and never a panic; and the online and offline audit verifiers never report
  VALID for a damaged audit row or latest checkpoint. Two classes of cases are excluded while they are under review and tracked privately (refs KTAMPER-1-A, KTAMPER-1-B; `TestExcludedClassesStillFire` fails when one stops firing). Why: the AAD binding (#94) is only as strong as the weakest read route; no test
  damaged stored columns through the real core API. Guard: `internal/tamperbind`
  `TestTamper_SecretVersions`, `TestTamper_AuditRows`, `TestTamper_AuditCheckpoints`,
  `FuzzTamper`, `TestEveryColumnIsClassified`, red proofs `TestRedProof_*`, limits in `docs/fuzzing/tamper-binding.md`.
