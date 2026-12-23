- **INV-ROTATION-cloud-delete-ordering** The GCP service-account and Azure app-secret rotation
  executors delete a prior key/secret only for an id that a delivered list named, never the one
  they just created except to roll it back after a failed commit (INV-ROTATION-commit-before-delete), and (Azure always; GCP below the 10-key cap) only after the new key has been
  created: Azure has no at-cap eviction, so at Graph's cap `addPassword` is refused and nothing is
  removed; GCP evicts at the cap ONLY a named Disabled key (GCP-EVICT-1, issue #5630); with every key enabled, or no named disabled key, it refuses with a plain retryable error before any delete or create, and never calls DeleteKey("") on the eviction path. Guard: `internal/rotation`
  `FuzzGCPServiceAccountRotateHostileIAM` and `FuzzAzureAppRotateHostileGraph`
  (status/framing/encoding/truncation/fault and JSON field-level programs against a loopback
  backend that logs request order; pristine control per scenario), with the ordering oracles
  proved red by planted mutants in `TestAzureHostileOraclesCatchMutants` and
  `TestGCPSAHostileOraclesCatchMutants`. **Not covered / open**: a create that fails after the disabled-key eviction leaves
  the account one (disabled) key short with a plain error (no `PartialRotationError`), and the post-create cleanup still
  passes a nameless listed key to DeleteKey("") (`HK-GCPSA-DELETE-EMPTY-NAME`); the prior deletes
  run only after the new credential is stored (#5617, INV-ROTATION-commit-before-delete). Eviction proof:
  `TestGCPSA_AtCap_AllEnabled_RefusedWithoutDeleting`, `TestGCPSA_AtCap_EmptyNames_NeverDeletesEmptyName`
  and the hostile oracles `O5/at-cap-evicts-enabled-key`, `O5/at-cap-create-without-freeing-disabled`,
  `O5/at-cap-all-enabled-touched`. The
  other `HK-*` entries in the two targets are low-severity hardening (SDK/client accepts a 2xx
  other than 200 or ignores a transport error after a whole JSON document, then deletes the keys
  that document named).
