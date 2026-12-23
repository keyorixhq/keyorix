# validation_strictness_allowlist.d

Rows of the validation-strictness oracle (`TestValidationStrictnessOracle`,
`server/http/validation_strictness_oracle_test.go`): a mutation of a request
body that the declared schema in `handlers/openapi.yaml` rejects and the router
still answers 2xx. One file per row, named `<operation>.<field>-<kind>.tsv`,
holding a single tab-separated row:

    operation  mutation  reason

- `mutation` is the oracle's name for it, `<field> <kind>` (for example
  `tags absent`).
- `reason` says why production accepts it: a documented reading the spec does
  not express yet, or `known-open (<tracking id>)` for a row awaiting a fix.

A row whose mutation production now refuses fails the test as stale: delete the
file in the PR that changes the behaviour.
