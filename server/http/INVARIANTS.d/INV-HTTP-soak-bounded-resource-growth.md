- **INV-HTTP-soak-bounded-resource-growth** Under a sustained, seeded stream of mixed
  operations (secret create/read/update/rotate/delete, login/logout token churn, audit
  reads, project/environment churn) against the real in-process stack (NewRouter + auth
  middleware + handlers + core + crypto + storage), the server's resource use does not
  grow without bound: the goroutine count, the open-file-descriptor count and the
  on-disk database+WAL size per logical record each stay flat (their least-squares
  slope over the second half of the run stays under a calibrated per-10k-operations
  ceiling unless the trend is genuinely monotonic); the live heap after GC grows at
  most 300 B/op over the second half (Theil-Sen rate; over it, the run drives more
  operations and fails only if they grow at that rate too); and the latency of a fixed
  probe read, in units of a constant-cost control request measured in the same window,
  does not drift (late over 1.15x early drives more operations; the Theil-Sen line
  through the run and those operations must end within 2.0x its start). This is
  the leak class a per-input fuzzer cannot see (it rebuilds or resets state every
  iteration). Why: a long-lived daemon that leaks a goroutine, an fd, a heap allocation,
  or an un-pruned row per request stays green on every unit test and every per-input
  fuzzer, then exhausts a limit in production days later (precedent: a per-fixture
  `time.AfterFunc` coalescer re-armed against a closed DB pinned a whole core graph).
  Guard: `soak_bounded_growth_test.go` (`TestSoakBoundedGrowth`, SQLite always +
  PostgreSQL when `KEYORIX_TEST_PG_DSN` is set; thresholds calibrated in its doc comment). Not covered: background
  schedulers/rotation loops (this harness wires NewRouter+core, not server/main's
  `startSchedulers`, so their growth is out of scope and is exercised by the kill-9/edge
  soak drills instead); a remote client's connection-pool fds (requests run over a local
  httptest.Server + keep-alive client); growth slower than the calibrated per-10k-ops
  ceiling; and, on the default 1.5k-op CI run, a heap leak below ~75-230 B/op: a healthy
  run already grows 68-227 B/op while the store's secret metadata cache and the token
  cache fill (both capped; flat from ~80k ops), and the limit sits above that
  (SOAK-FLAKE-1; before it, the HeapInuse oracle missed anything under ~2.8 KiB/op).
  Calibration, and the planted defects that must fail it (`KEYORIX_SOAK_PLANT=heap|
  goroutine|latency`, `soak_plant_test.go`), are in the test's CALIBRATION comment;
  the limits are pinned by `TestSoakHeapOracle_*` and `TestSoakLatencyDriftOracle_*`. No
  workflow runs a longer soak.
