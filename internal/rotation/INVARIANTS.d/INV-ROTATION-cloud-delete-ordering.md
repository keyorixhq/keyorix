- **INV-ROTATION-cloud-delete-ordering** The GCP service-account and Azure app-secret rotation
  executors delete a prior key/secret only for an id that a delivered list named, never the one
  they just created, and (Azure always; GCP below the 10-key cap) only after the new key has been
  created: Azure has no at-cap eviction, so at Graph's cap `addPassword` is refused and nothing is
  removed; GCP evicts at the cap, choosing a Disabled key first. Guard: `internal/rotation`
  `FuzzGCPServiceAccountRotateHostileIAM` and `FuzzAzureAppRotateHostileGraph`
  (status/framing/encoding/truncation/fault and JSON field-level programs against a loopback
  backend that logs request order; pristine control per scenario), with the ordering oracles
  proved red by planted mutants in `TestAzureHostileOraclesCatchMutants` and
  `TestGCPSAHostileOraclesCatchMutants`. **Not covered / open**: the
  GCP executor still evicts the oldest ENABLED key when all ten are enabled
  (`HK-GCPSA-AT-CAP-EVICTS-ENABLED`, reproducer `TestGCPSAHostileKnownFindingsReproduce`;
  UNGUARDED against a refuse-at-cap rule, open for GCP in #5606), and a create that fails after an
  eviction leaves the account one key short with a plain error (no `PartialRotationError`). The
  other `HK-*` entries in the two targets are low-severity hardening (SDK/client accepts a 2xx
  other than 200 or ignores a transport error after a whole JSON document, then deletes the keys
  that document named).
