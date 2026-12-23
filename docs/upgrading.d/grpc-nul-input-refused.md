## gRPC refuses a NUL character in a string field

The REST API has always answered 400 for a NUL character (U+0000) in the path, query or body of an authenticated `/api/v1` request. The gRPC API now does the same: a NUL in any string field of an authenticated request (nested messages, repeated fields, map keys and values, and every message of a client stream) is answered `InvalidArgument` with the text `request contains a NUL character in field <name>`, before the service handler runs. The text names the field and never repeats the content. A request without valid credentials still gets `Unauthenticated`.

Before, a NUL in such a field was accepted on SQLite and, on PostgreSQL, ended in `Internal` (SQLSTATE 22021).

The secret value itself is exempt, as on REST: `CreateSecretRequest.value` and `UpdateSecretRequest.value` may contain a NUL. A client that sent a NUL in any other string field (a secret name, a tag, a metadata key or value, a filter) must stop sending it.
