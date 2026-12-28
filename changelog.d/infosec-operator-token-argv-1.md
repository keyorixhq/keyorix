### Changed
- **The Kubernetes operator, ESO and Postgres TLS docs no longer put a token or password in a command's argument list**, where another local user could read it with `ps`: the renewal step patches the token Secret from an owner-only file (`kubectl patch --patch-file`), and the Secret-creation steps use `--from-file`.
