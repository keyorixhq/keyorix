## A start never deletes a DEK rotation's dek.key.pending

Before: when a server started and the database held no DEK-rotation redo marker, boot deleted
`dek.key.pending`. If the rotation had committed its re-encryption in another database (a start
against the wrong DSN, or before the data volume was mounted), that file was the only copy of
the DEK the rows are under, and they were lost.

Now a start never deletes it:

- **The database records nothing** (no `system_metadata` row and no encrypted row: an empty or
  freshly migrated database, or one without schema): the start is refused with
  `the key directory holds dek.key.pending but the database has no DEK epoch and no encrypted
  data`. Start against the database the rotation ran on; that start finishes the rotation. If
  it really is the right database, move `dek.key.pending` out of the key directory (keep it)
  and start again.
- **Any other database without a matching marker** (one in use, a marker for another DEK, or
  `storage.type: remote`): the file is moved aside to `dek.key.unbound-pending-<UTC stamp>` in
  the key directory and the start goes on. If the DEK epoch check then refuses the start, its
  message names that file; putting it back as `dek.key` recovers the rows. Delete a moved-aside
  file only once the server runs healthy on the right database.
