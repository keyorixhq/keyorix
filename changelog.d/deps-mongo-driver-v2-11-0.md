### Internal

- **`go.mongodb.org/mongo-driver/v2` bumped from v2.10.1 to v2.11.0.** The release adds configurable DNS SRV hostname validation (`SetSRVAllowedHostsSuffix`, `SetSRVHostValidator`), keeps the name-to-version mapping in client metadata when a version is empty, and gives `mongo.Connect` errors more detail. Keyorix sets none of the new options, so default behaviour is unchanged. Only `go.mod` and `go.sum` change. It does not carry a fix for the server-monitor heartbeat loop on a malformed `moreToCome` hello reply (GODRIVER-4295, upstream fix still open).
