# gate.d/ — opt a FINDING into or out of the CI re-fuzz gate

By default a FINDING is gated when its `docs/security-closures.d/<claim_id>.tsv`
row names a `Fuzz*` function as the proving test. Add a file here to change that.
One row per file, named `<claim_id>.tsv`, tab-separated, `#` starts a comment:

```
<claim_id>  <in|out>  <package>  <FuzzFunc|->  <reason>
```

| mode  | effect | package / func |
|-------|--------|----------------|
| `out` | the gate never runs this FINDING | `package` is informational, func is `-` |
| `in`  | adds `<package>` + `<FuzzFunc>` as a re-fuzz target of the FINDING, even though its closure is proven by a `Test*` | both required: `internal/foo` (no `./`), `FuzzXxx` |

The reason is required and shown in the gate's output. A malformed row (no reason,
unknown mode, bad package or function name) stops the gate with exit 2 rather
than being skipped. Use `out` for a FINDING whose fuzz target is too slow or too
flaky for a PR check, and say what covers it instead.

See `docs/fuzzing/finding-regate.md` for the exit codes and the workflow.
