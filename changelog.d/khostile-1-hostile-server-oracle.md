### Testing

- A programmable hostile server, a client oracle and a fuzz target (`FuzzCLIHostileDeviation`) now check that a server which lies (huge, endless or slow bodies, wrong Content-Length, deep or invalid JSON, redirects, cookies, TLS failures) cannot hang the CLI, make it read past its cap, or receive credentials on another host. Written up in `docs/fuzzing/hostile-server.md`.
