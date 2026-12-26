### Testing

- The weekly `internal/core` mutation-testing pass (`scripts/mutation-testing/`) is split into
  4 disjoint-file passes (`core-a`..`core-d`), instead of one run over the whole package.
  `internal/core` had grown too large to finish inside the weekly window or its memory budget:
  the 2026-11-10 run was OOM-killed after 24 minutes, the 2026-11-17 run ran 1d13h of CPU time
  and was killed without producing a result, and both the systemd timer and service were masked
  as a stopgap on 2026-11-18 and never re-enabled -- found silently dead for 40 days while
  investigating why `mutation-hotspots` had never been validated against real `internal/core`
  results. Group membership is computed at run time from the live, sorted file list (round-robin
  by alphabetical index), not a hand-maintained manifest, so it never drifts as files are added
  or removed; `fetch-mutation-results.sh` and `GUIDE.md` in `keyorix-audit-tooling` are updated
  to fetch/pass all 4 result files (`mutation-hotspots` already accepts repeated `--result`
  entries for the same package directory and dedupes).
