### Security

- **`github.com/klauspost/compress` in the `operator/` module bumped from v1.20.1 to v1.20.5 (GHSA-fpmh-frq8-7rj8, zstd decoder panic on a crafted two-block frame, fixed in v1.20.2).** The root and `cli/` modules already resolved v1.20.5 and the other modules do not carry the library, so `operator/go.mod` and `operator/go.sum` are the only files that change. No operator package links the library in a normal build (it is reached only through a dependency's test package), so this removes the alert and the stale pin rather than a reachable crash.
