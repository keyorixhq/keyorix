## Kubernetes operator: operator and server must come from the same release

The operator now treats an HTTP 404 from `GET /api/v1/secrets/value?ref=` as "the secret is
gone" (and, with `prunePolicy: Delete`, deletes the target Secret) only when the 404 body
carries `details.reason: "secret_not_found"`. The server adds that reason to the by-ref 404
for a secret that does not exist; `error`, `message` and `code` keep their values.

What you must do: upgrade the Keyorix **server first** (or in the same step), then the
operator. Against an older server, a secret that was really deleted is no longer pruned: the
`KeyorixSecret` shows `Ready=False`, reason `SyncError`, with a message saying the server did
not recognise the request and that operator and server must come from the same release, and
the operator retries with backoff. The target Secret keeps its last synced value until the
server is upgraded. The same message appears behind a proxy or with a wrong `keyorixURL` path
that answers 404; nothing is deleted in that case either.

A 401 never wipes, and since #5977 a 403 never wipes either (see "Kubernetes operator: a
403 no longer removes a synced Secret").
