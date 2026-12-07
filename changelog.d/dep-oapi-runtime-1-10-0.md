### Fixed

- github.com/oapi-codegen/runtime is updated from v1.9.1 to v1.10.0 in the root, cli and migrate modules. The release carries the upstream fix we contributed (oapi-codegen/runtime#200): the Email type now rejects a quoted local part that would not round-trip instead of storing a value it cannot write back (KFZ-2026-195).

### Testing

- The oapi-codegen/runtime Email fuzz oracle no longer tolerates the quoted-local-part deviation; a guard test keeps the upstream fix pinned.
