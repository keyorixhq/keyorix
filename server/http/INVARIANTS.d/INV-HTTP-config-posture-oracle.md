- **INV-HTTP-config-posture-oracle** A configuration that passes `config.Load`, `Config.Validate`
  and `NewRouter` must meet the posture properties in `docs/fuzzing/config-posture.md`
  (anonymous requests refused on every non-public route, security headers, no foreign CORS
  origin, no debug endpoints, structural TLS/storage checks) unless an
  `InsecureSettingsRegistry` entry listed in `postureRelaxers` is in effect. The oracle is
  `CONFIG-ACCEPTED-UNSAFE` when this fails. It does not verify `internal/startup` checks, TLS
  on a socket, key-material or bootstrap posture (P7, P9). Guard: `server/http`
  `TestConfigPostureOracle_Seeded`, `FuzzConfigPostureFromBytes`; the checker is proven by
  `TestPostureCheckerDetectsMutations` and `TestConfigPostureOracle_PlantedDefaultCaught`.
