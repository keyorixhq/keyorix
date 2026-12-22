### Changed

- The CLI no longer prints the configured token when a server error message repeats it. The token (and `Bearer <token>`) is replaced by `[redacted]` in the error text of every command that reports a server error; exit codes and the rest of the text are unchanged.

### Testing

- A programmable hostile server, a client oracle and a fuzz target (`FuzzCLIHostileDeviation`) now check that a server which lies (huge, endless or slow bodies, wrong Content-Length, deep or invalid JSON, redirects, cookies, TLS failures, an error body that repeats the token) cannot hang the CLI, make it read past its cap, print the token, or receive credentials on another host. Written up in `docs/fuzzing/hostile-server.md`.
