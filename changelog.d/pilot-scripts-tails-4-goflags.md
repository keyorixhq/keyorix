### Fixed
- **`guard-meets-open-prs.sh` no longer aborts when `GOFLAGS` is unset.** The `go test` line expanded `${GOFLAGS//-trimpath/}` under `set -u`, so on a machine or CI step without `GOFLAGS` the run died with "GOFLAGS: unbound variable" before testing any target (#5326). `--self-test` now drives the script on a throwaway repo with a fake `go`, with `GOFLAGS` unset and set.
