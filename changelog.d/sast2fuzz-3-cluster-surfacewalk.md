### Testing

- Add `FuzzSASTCluster_2d13cdb634ab`, a sast2fuzz-derived fuzz harness
  covering the four alerts (three `go/keyorix-ssrf-unvalidated-outbound-request`,
  one `go/disabled-certificate-check`) clustered in
  `scripts/metrics/surfacewalk`'s `probe()`/`probeClient`. The dev-only
  measurement CLI's single call site already gates every URL through
  `requireLoopbackURL`; the harness fuzzes that control directly against an
  independent loopback judgment rather than the already-documented,
  non-attacker-reachable `probe()` path itself.
