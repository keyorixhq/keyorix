### Fixed

- **The release-path self-tests no longer run for longer than go test's default timeout, and a hang names itself.** `TestShellVerifiersReadChecksumsOnce` ran its five shell self-tests one after the other (the rc-gate one alone waited out two 30-second bounds on stub servers that never exit), so the sum passed 10 minutes and the package died at `go test`'s own timeout with no subtest named. The subtests now run in parallel, each is bounded and fails with its own name and the bound it was given, and the rc-gate self-test shortens the wait for a binary that should refuse to start through `RC_GATE_AIRGAP_REFUSE_SECS` (a test hook; a gate result made with it set is not eligible for sign-off, like the other hooks).
- **The chart's schema check no longer depends on raw.githubusercontent.com.** `scripts/ci/kubeconform.sh` reads the Kubernetes schemas the chart renders from `scripts/ci/kubeconform-schemas/` first (the scheduled `helm-chart` run of 2026-12-25 failed on the download, 9 of 17 resources, after kubeconform's own retries). `KUBECONFORM_OFFLINE=1` has no remote location, so a kind without a vendored schema fails instead of being skipped. `ci.yml` still has to call the wrapper; that change is outside this PR.

### Documentation

- **`docs/releases/RELEASE-CHECKLIST.md` lists what a tag still needs that no native session can prove** (pilot-pack claims at the tag, Compose restore into wiped volumes, `deploy/trust/` and licence keys, the Sigstore bundle among the release assets, the blockers and numbers checks), each row naming its checking script or "manual".
