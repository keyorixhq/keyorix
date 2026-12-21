# scripts/fuzzing/targets.d/ — one fuzz target per file

Each file is named `<pkg-slug>__<FuzzName>.conf`, where `<pkg-slug>` is the
target's Go package path with every `/` replaced by `-` (e.g.
`internal/core/rules` → `internal-core-rules`). File content is the same
`<go-package-path>|<FuzzFuncName>|<go-test-fuzztime>` line this repo's fuzz
targets have always used, optionally preceded by `#`-comment lines explaining
why the target exists and how its duration was chosen.

## Adding a target

Add a new `<pkg-slug>__<FuzzName>.conf` file here (copy an existing one for the
format) and commit it. Nothing else needs regenerating. CI (`fuzz-targets` job)
fails if the new `func FuzzXxx` doesn't actually exist in the tree, or if a
declared target no longer does.

**This is the whole point of the split**: a new target is a new file, so two
PRs adding two different targets never touch the same line and never conflict.
Before this, every fuzz-target PR appended a line to one shared
`targets.conf`, and any two such PRs open at once were a guaranteed merge
conflict — this directory replaces that with one-file-per-target.

## targets.conf is not committed

`scripts/fuzzing/targets.conf` used to be generated from this directory and
committed for the external rig. Every target PR rewrote it, and two PRs whose
targets sort next to each other conflicted on it and dropped out of the merge
queue. It is now gitignored and generated only on demand:

```
scripts/fuzzing/gen-targets-conf.sh           # writes scripts/fuzzing/targets.conf (gitignored)
scripts/fuzzing/gen-targets-conf.sh --stdout  # prints the flat list
```

`gen-targets-conf.sh --check` (CI `fuzz-targets` job and the pre-push hook)
fails if `targets.conf` is tracked by git again. The rig tools read this
directory directly: `crbx-fz targets|vdiff-plan|bump-check --conf
scripts/fuzzing/targets.d` and `fz.py found-by-proposal` (corobix-private).

## Tier / batch context (was section-banner comments in the old single file)

The old `targets.conf` grouped targets under a few section banners; those
targets' own per-file comments preserve the immediately-adjacent rationale,
but the banner framing text itself is reproduced here for context:

- **Tier-1** (`#1889`, added 2026-09-15): PAT scope/CIDR decode, SCIM token
  strength, secret ACL/ref parsing, bundle key PEM parsing, encryption
  envelope deserialize, and the SAML response parse path — a
  security-weighted initial guess, re-tuned once saturation data exists.
- **Tier-2** (`fuzz/tier2-jwk-mcp`): data/inspection-selected walled parsers —
  JWKS key parsing, MCP stdio JSON-RPC, and the SAML XSW structural family —
  targets not reached by the static-resolver OIDC harness or byte-level SAML
  parse target.
- **Behind-the-wall soak** (`fuzz/behind-the-wall-batch`): pours mutation
  *past* a signature/JSON wall by signing/encoding each iteration's fuzzed
  content with a trusted key, so the code behind the wall (claim semantics,
  assertion extraction, attestation formats) actually gets exercised instead
  of dying at the wall on every run.

Per-target rationale (duration, what it catches, real findings) lives in each
target's own file in this directory, not in this README.
