### Fixed

- github.com/oapi-codegen/runtime is updated from v1.9.1 to v1.10.0 in the root, cli and migrate modules. The release carries the upstream fix we contributed (oapi-codegen/runtime#200): an Email with a quoted local part is no longer accepted on input and then rejected on output, so a server-supplied address can no longer make a CLI value unserializable (KFZ-2026-195).

### Testing

- The oapi-codegen/runtime Email fuzz oracle no longer tolerates the quoted-local-part deviation; a guard test keeps the upstream fix pinned.
