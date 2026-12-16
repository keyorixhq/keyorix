### Internal

- **Three dependencies bumped: `github.com/redis/go-redis/v9` v9.24.0 to v9.24.1, `github.com/getkin/kin-openapi` v0.153.0 to v0.154.0, `github.com/digitorus/pkcs7` to 7cfcfa4eef35.** go-redis v9.24.1 is a patch release (the RESP reader no longer allocates a bulk reply up front from the announced length, among other fixes); kin-openapi v0.154.0 collects a series of parser and validation fixes plus `ReadFromURIPerLoader`; pkcs7 adds RSASSA-PSS signer-info support in `sign`. Only `go.mod` and `go.sum` change.
