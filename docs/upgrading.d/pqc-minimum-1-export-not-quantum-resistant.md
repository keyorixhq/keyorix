## Encrypted secret exports print a not-quantum-resistant note; the inventory lists them

**What changes.** `keyorix secret export --format encrypted-json` (also selected by `--encrypt-for`)
prints one more line on stderr:

    NOTE: this encrypted export protects its key with RSA only and is not quantum-resistant: ...

Standard output, the file and the exit code are unchanged. The crypto inventory and its CBOM gain one
always-present asset, `secret-export` (class `export-encryption`, RSA-OAEP-256), scored
quantum-vulnerable, so `summary.total` and `summary.quantum_vulnerable` each grow by one.

**Who should check.** Scripts that treat any stderr output of `secret export` as a failure, and
dashboards or alerts keyed to the inventory's asset or quantum-vulnerable counts.
