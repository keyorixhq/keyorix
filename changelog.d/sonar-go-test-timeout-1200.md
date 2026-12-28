### Internal
- CI: the SonarCloud coverage step now runs `go test` with a 1200 s timeout instead of 600 s, for both the full run and the changed-packages run, so PRs that touch slow packages such as `server/faultops` get a coverage figure instead of a failed analysis.
