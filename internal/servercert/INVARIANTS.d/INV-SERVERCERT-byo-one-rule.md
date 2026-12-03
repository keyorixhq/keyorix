- **INV-SERVERCERT-byo-one-rule** Under `server.certificates.source: byo` every pair a TLS
  listener could serve passes `Validator.Check` first: at start (`NewBYOReloader` fails, so
  the listener does not start) and on every hot reload (tlsreload's Validate hook; the
  previous pair stays). `Inspect` (posture, diagnose) loads the pair with
  `tlsreload.LoadPair` and runs the same `Check`, so a pair is never reported as fine while
  the server would refuse it, or the reverse. The refusals are ADR-126 2.5: key/certificate
  mismatch, RSA under 2048 bits or a curve other than P-256/P-384 (Ed25519 accepted), no SAN
  (common name only), a configured name not covered, outside the validity window on a
  plausible clock, no chain to `ca_bundle_file` (or the system roots) with serverAuth; and
  `byo` without `server.certificates.names`. An implausible clock is a warning, not a refusal.
  Guard: `internal/servercert` `TestBYOValidator_Table`, `TestNewBYOValidator_Refusals`,
  `TestBYOReloader_StartAndReload`, `TestListenerCertificate_SourceSelection`,
  `TestInspect_BYO`; `server` `TestCreateTLSConfig_BYO_RefusesAtStart`; `server/grpc`
  `TestCreateGRPCTLSConfig_BYO`.
  **Not covered**: the CA bundle is read once at start (a changed bundle needs a restart);
  revocation is not checked (ADR-126 offers none for byo).
