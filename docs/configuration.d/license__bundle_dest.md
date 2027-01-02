### `license.bundle_dest`

`license.bundle_dest` (string, default unset) is the directory that `keyorix bundle import
--dest` stages update bundles into, on the host the server runs on. When it is set, the server
never judges its licence earlier than the signed release date of the last bundle imported there,
in addition to the build date of the binary.

```yaml
license:
  bundle_dest: /opt/keyorix/staged
```

The server reads the signed manifest record that `bundle import` leaves in the directory once,
at start, and uses its release date only when its signature verifies against the update keys
built into the binary. A host clock set back to before that date then cannot revive a licence
that had expired by it; a licence in date at that date keeps granting, with a `WARNING` naming
the clock.

Unset, the floor is the build date of the binary only. Set, but the directory is missing or
unreadable, holds no record, or holds a record that does not verify, the floor stays the build
date and the server logs a `WARNING` naming the directory; it still starts. The setting never
lowers the floor below the build date. A new import is taken into account at the next restart.
