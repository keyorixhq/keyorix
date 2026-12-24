# Text-safety map

User-written text (names, free text, identity-provider claims, secret values) is stored
once and printed in several places. This map records, for each kind of text and each kind
of output, which encoder applies and where a test covers it.

- `docs/textmap.d/fields__*.tsv`: one row per exported string field of the storage
  models, the gRPC messages and the HTTP response types, with its text class
  (`names`, `free-text`, `values`, `claims`, or `system` when no user-written text reaches it).
- `docs/textmap.d/matrix.tsv`: one row per text class and output kind (`CLI`, `log`,
  `email`, `CSV`, `HTML`, `markdown`, `JSON`, `header`, `MCP`) with a status
  (`covered`, `partial`, `gap`, `by-design`, `not-applicable`), a reference path and a note.
- Guard: `TestTextMap_EveryTextFieldAndOutputIsClassified` in `internal/docsdrift`
  reports a field with no row, a row whose field is gone, an unknown class or status, a
  missing matrix cell and a reference path that does not exist. It does not judge whether
  a classification is right; that stays a review question. It scans only the directories
  listed in `textmapScanDirs` and skips unexported and non-string fields. It scans
  unexported struct types (the HTTP response types are unexported) and anonymous nested
  structs, keyed `Type.Outer.Inner`; a struct declared inside a function body is not seen.

When you add a string field to one of those types, add a row to the fragment for its source
file. When you add an output kind, extend the matrix and the guard's list.

Related tests: `internal/logging/text_sink_test.go` (log formats),
`server/grpc/services/name_text_grpc_test.go` (names over gRPC),
`internal/core/sso_claim_text_test.go` and `internal/core/saml_claim_text_test.go`
(identity-provider claims), `server/grpc/interceptors/metadata_text_test.go` (request metadata).
