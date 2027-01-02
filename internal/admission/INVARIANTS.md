# internal/admission invariants

Read this before changing anything in `internal/admission`. It is the ADR-142 per-replica
in-flight limit: the `Limiter` (slots, the export sub-limit, the bounded wait queue), the
REST and gRPC class tables (`classes.go`) and the admission metrics (`metrics.go`). The
transports that call it (`server/middleware` `Admission`, `server/grpc/interceptors`
`AdmissionInterceptor`) keep their own invariants (`INV-MW-admission-*`,
`INV-HTTP-admission-*`).

Format: `INV-ADMISSION-NN <rule>. Why: <source>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-ADMISSION-<slug>.md`, one per file.
