### Fixed

- API: `addSecretVersionComment` (`POST /secrets/{id}/versions/{version}/comments`) is documented as `201 Created` with the comment under `data.comment`, matching what the handler has always answered. The generated API client and `keyorix secret version comment add` read the 201 body; before this the CLI could not read the comment from the response.

### Testing

- API: contract tests now fail on a response status the operation does not declare in `openapi.yaml` (`IncludeResponseStatus`); before, such a response passed unchecked.
- API: new report-only guard `TestOpenAPIStatusParity` compares the statuses the router answers with the spec in both directions (an undeclared 4xx, a declared success status no probe gets back). Known gaps are listed in `server/http/testdata/openapi_status_parity_baseline.tsv`, which can only shrink.
