- **INV-CORE-dynamic-admin-dsn-every-write-checked** Every path that writes a dynamic-secret
  config's `admin_dsn` from caller input (`CreateDynamicSecretConfig`,
  `UpdateDynamicSecretConfigAdminDSN`) checks, before anything is stored: dynamic-secret admin
  authority of the actor at the config's scope (`requireDynamicSecretAdminAuthority`), the
  SSRF host guard (`enforceDynamicSecretSSRFGuard`, `netutil.ValidateAdminDSNHosts`; an empty
  host such as `[]:3306` is refused), the refused options (`dsn.CheckLocalFileOptions`: local-file
  options, plus option values the egress guard refuses, mysql `compress=true`/`1`) and the
  transport policy (`checkAdminDSNTransportOnSave`: a postgres/mysql DSN whose parsed driver
  config does not verify the server certificate, or a redis `skip_verify=true` / mongodb
  `tlsInsecure=true` DSN, is refused unless the operator allowed insecure transport, #4374,
  N1-T04; no soft period on save; a stored redis/mongodb one gets no soft period at issue either;
  a redis `redis://` or mongodb DSN without TLS is refused the same way, as a validation error
  whose text names the option and the fix but no host, DSN-SAVE-TAILS-2), a postgres/mysql/redis/mongodb
  DSN that names no host (`dsn.CheckNamesHost`, checked before the transport policy: a unix socket
  path counts as a host, DSN-SAVE-TAILS-2, redis and mongodb DSN-SAVE-TAILS-1), a redis or mongodb DSN
  that its parser refuses (`checkAdminDSNParsesOnSave`, through `ports.DynamicAdminDSNParseChecker`,
  checked after the host, which stays silent on a DSN net/url cannot read: the engine runs the parse steps its connect runs, a `mongodb+srv://`
  one only through net/url since the driver's parse looks up DNS, and answers a fixed-reason
  `*dynamic.DSNParseError` that repeats no part of the DSN, INFOSEC-DSN-REFUSE-1; a stored one
  fails at issue with the same fixed reason); the API client gets both refusals' own text, HTTP 400
  (`server/http/handlers` `TestDynamic_CreateConfig_SaveRefusalReachesClient`,
  `TestDynamic_UpdateAdminDSN_SaveRefusalReachesClient`); it stores the DSN only encrypted, bound to the config's
  (id, project, environment), through the column-scoped `SetDynamicSecretConfigAdminDSN`; and
  no audit row, log line or error it produces carries the DSN. The replace commits in one
  transaction with its audit row, and while the config has an active or revoke_failed lease it
  must name the same revoke target as the stored DSN (`requireSameTargetWhileLeasesLive`,
  `dsn.RevokeTarget`: host and port with the driver's default port; for kubernetes api_server,
  namespace and revocable; a target that cannot be read on either side is refused): those leases
  are revoked through it, and a revoke on another server would mark them revoked while the role
  lives on. The read-only listing of configs with a refused option
  (`ListProjectConfigsWithRefusedAdminDSN`) has the same authority gate and returns config and
  option names only. Why: an update path that skipped one check would re-open what create closes
  (#162 authority, the SSRF guard, #3952 file options). Guard: `internal/core`
  `TestDynamicSecrets_UpdateAdminDSN_RefusesWhatCreateRefuses`, `_NonAdminRefused`,
  `_AuditFailureChangesNothing`, `_DSNNeverLeaves`, `_LiveLeasesPinTheHost`,
  `_LiveLeasesPinKubernetesTarget`, `internal/core/dsn` `TestRevokeTarget_*`,
  `TestDynamicSecrets_ListProjectRefusedAdminDSN_Gate` (SQLite, PostgreSQL pg-gated);
  `TestDynamicSecrets_CreateConfig_RefusesLocalFileOptions` for create;
  `TestDynamicSecrets_CreateConfig_RefusesSQLTransportThatDoesNotVerify`,
  `TestDynamicSecrets_UpdateAdminDSN_RefusesSQLTransportThatDoesNotVerify`,
  `TestDynamicSecrets_CreateConfig_RefusesNoSQLSkipVerify`,
  `TestDynamicSecrets_UpdateAdminDSN_RefusesNoSQLSkipVerify`,
  `TestDynamicSecrets_CreateConfig_RefusesPlaintextNoSQL`,
  `TestDynamicSecrets_UpdateAdminDSN_RefusesPlaintextNoSQL` for the transport policy;
  `TestDynamicSecrets_CreateConfig_RefusesHostlessDSN`,
  `TestDynamicSecrets_UpdateAdminDSN_RefusesHostlessDSN` and `_HostNamedDSNAccepted` for the host;
  `TestDynamicSecrets_CreateConfig_RefusesUnparsableNoSQLDSN`,
  `TestDynamicSecrets_UpdateAdminDSN_RefusesUnparsableNoSQLDSN`,
  `TestDynamicSecrets_IssueFromStoredUnparsableNoSQLDSN_FixedReason` and internal/dynamic
  `TestCheckAdminDSNParses_RefusesWhatConnectRefuses` for the parse;
  `TestValidateAdminDSNHost_EmptyHost` and `internal/core/dsn`
  `TestCheckLocalFileOptions_MySQLCompress` for the empty host and mysql compress. Configs
  stored before a check existed are logged once per config at startup
  (`TestDynamicSecrets_LogStoredAdminDSNRefusals`; plaintext and hostless ones:
  `TestDynamicSecrets_StartupScan_ListsStoredPlaintextAndHostless`,
  `TestDynamicSecrets_StartupScan_ListsStoredHostlessNoSQL`). The transport check asks the engine (`ports.DynamicAdminDSNTransportInspector`); an
  engine that does not implement it is not checked (`TestNew_SQLEnginesCarryTheTransportPolicy`
  in internal/dynamic pins that the real postgres/mysql engines do).
  **Not covered**: a lease issued between the target check and the write; a third writer of
  `admin_dsn` added later is not detected by a static guard.
