# fuzzkit/stdkit

This is a standalone Go module (`github.com/keyorixhq/keyorix/fuzzkit/stdkit`) holding the
fuzz-oracle helpers that need nothing from Keyorix. Its only dependency is
`golang.org/x/sys`, used for the per-thread CPU clock in `boundedwork`. A new project can
take this directory as is.

> **Licence pending.** Every file carries
> `SPDX-License-Identifier: LicenseRef-Keyorix-LICENSE-1-pending`. Do not copy this module
> into another project until the owner's licence decision (LICENSE-1) is recorded.

| Package | What it gives a harness | Source |
|---|---|---|
| `fuzzutil` | `Guard` (panic and hang budget per input), stall monitor, swarm feature subsets | generated from `internal/fuzzutil` |
| `boundedwork` | CPU-time and allocation budget per input, to catch super-linear work | generated |
| `complexity` | growth-curve check: work as a function of input size | generated |
| `canary` | mint unique canary secrets and scan any output for them | generated from `internal/fuzzutil/canary` (+ `internal/canary`) |
| `sinkspec`, `taint` | declare sinks; flag a tainted value that reaches one | generated |
| `schedfuzz` | seeded deterministic scheduler for concurrency harnesses | generated from `internal/testutil/schedfuzz` |
| `dict` | token decoder: native Go fuzzing with a dictionary | **canonical here** |
| `dictgen`, `cmd/dictgen` | build a dictionary from a package's comparison literals | **canonical here** |

## Generated packages: do not edit them here

Files that begin with `// Code generated ... DO NOT EDIT.` are copies of the Keyorix
sources named in their header. Edit the source, then regenerate from the repository root:

```sh
go test ./internal/fuzzutil -run '^TestStdkitMirror$' -update-stdkit
```

`TestStdkitMirror` fails in CI when a copy drifts from its source, and when a copy would
carry a Keyorix path. That covers imports and also string literals, because a symbol-path
match would behave differently here.

## Rules

- **No `func Fuzz...` in this module.** CI's targets-drift check does not list nested
  modules, so a fuzz target here would never run. Fuzz targets live in the project that
  uses the kit.
- Standard library only (plus `golang.org/x/sys`). A helper that needs a third-party
  module stays out.
- Build and test with `GOWORK=off`:

  ```sh
  cd fuzzkit/stdkit && GOWORK=off go vet ./... && GOWORK=off go test ./...
  ```

See `docs/fuzzing/kit/` for the inventory, the day-1 checklist, the ClusterFuzzLite
proposal and the dictionary guide.
