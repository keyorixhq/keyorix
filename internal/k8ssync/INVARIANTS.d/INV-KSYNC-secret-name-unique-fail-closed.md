- **INV-KSYNC-secret-name-unique-fail-closed** The fetcher resolves a secret only from an
  answer that names exactly the requested project, environment and name, with a non-zero
  id; any other answer (another name — case differences included —, another or missing
  project/environment, id 0, no data) is refused with a plain error, never resolved and
  never `ErrUpstreamGone`: which secret the operator meant is unknowable from a
  contradicting answer, so using it could materialise the wrong value, and reading it as
  "gone" would wipe the synced copy. A server status maps as everywhere else: 404/403 →
  `ErrUpstreamGone`, 409 SecretExpired/SecretSuspended → their own sentinels, 401 →
  `ErrUnauthorized`, 5xx → `ErrServerError`. Uniqueness of a name within (project,
  environment) is the SERVER's guarantee (partial unique index
  `uniq_secret_nodes_project_env_name_active` on `secret_nodes (project_id, environment_id,
  name) WHERE deleted_at IS NULL`, `internal/storage/factory.go` `ensureSecretNodeNameIndex`);
  the fetcher no longer reads a list in which a duplicate could show (it used to walk every
  page to find one, KFZ-2026-171 / fuzz-corpus#176, commit a604d6191). Why: `resolveID`
  (`keyorix_fetcher.go`, ADR-133). Guard: `TestFetcher_ByNameAnswerForAnotherSecretFailsClosed`,
  `TestFetcher_ByNameEntryOutsideScopeFailsClosed`, `TestFetcher_ByNameStatusMapping`, with
  `TestFetcher_SingleSecretMatchStillResolves` as the liveness control (`internal/k8ssync`);
  the name/scope checks were watched fail with them removed. The server NFC-normalises and
  trims the looked-up name, so a ref in another normal form is refused (plain error), where
  the list path reported it gone.
