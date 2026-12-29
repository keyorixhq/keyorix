- **INV-CORE-project-create-includes-its-environments** `CreateProject` and
  `CreateProjectWithEnvs` commit the project row together with every environment it is created
  with (the default set, or the requested names with repeats collapsed), in one transaction: a
  failed or panicking environment insert fails the create, which rolls the project back and
  answers an error on every transport (REST and gRPC call the same core). A success therefore
  always names a project with all its environments; no project is committed short an
  environment while its caller is told it succeeded. Why: FAULT-TRIAGE-1 (the seed step was
  non-fatal, so both transports answered success for a project missing an environment).
  Guard: `catalog_project_env_seed_failure_test.go:TestCreateProject_EnvironmentSeedFailure_FailsTheWholeCreate`,
  `TestCreateProjectWithEnvs_EnvironmentSeedFailure_FailsTheWholeCreate`;
  `create_ops_pg_savepoint_test.go:TestCreateProject_Postgres_EnvSeedFailureRollsBackTheProject`
  (a real failing statement on PostgreSQL); `server/faultops`
  `TestCreateProjectSeedFault_FailsTheCreateAndLeavesNothing` (every environment insert, error,
  panic and effect-then-error, both transports, every oracle).
