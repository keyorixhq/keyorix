- **INV-MW-project-mfa-fault-is-outage** A per-project MFA policy that could not be
  read (any `ProjectRequiresMFA` error other than `storage.ErrProjectNotFound`; core
  returns it as `ErrStorageReadUnavailable`) refuses the request with the outage
  answer, 503 `storage_unavailable` + Retry-After over HTTP and `codes.Unavailable`
  over gRPC, never with the 403 `ProjectMFARequired` / PermissionDenied verdict, and
  the body repeats nothing of the cause. A project that really requires MFA keeps the
  unchanged 403 text. Handlers outside this package can only reach the gate through
  `RefuseProjectMFA` / `RefuseProjectsMFA` / `ProjectMFAVerdict` +
  `WriteProjectMFARefusal`: the bool gate is unexported, so pairing a bare bool with
  the 403 writer no longer compiles. Why: #5787 — a GetProject fault told the caller
  to enrol a second factor during a database outage. Guard:
  `TestProjectMFAGate_StorageFaultIsOutageNotMFARequired`,
  `TestProjectMFAGate_PolicyVerdictsUnchanged`, `TestWriteProjectMFARefusal` (this
  package), `TestEnforceProjectMFA_StorageFaultIsUnavailable` (server/grpc/services),
  `TestDenyAuthz_ProjectMFAPolicyFaultIsOutage` (server/http/handlers), and the
  error-class oracle `TestErrorClassOracle_StorageFaults` (server/faultops, GetProject
  on every route, no known-open row).
