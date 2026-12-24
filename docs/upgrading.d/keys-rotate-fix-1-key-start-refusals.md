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

`admin encryption init` no longer generates a KEK file next to an existing wrapped DEK. Before,
with `dek.key` present but the provider's KEK file missing (`kek.salt` for the password provider,
the `wrapped_key_path` file for aws-kms, gcp-kms and azure-kms), init generated a new one, failed
to unwrap the DEK with it and left the new file in the key directory, where it had to be removed
before the real one could be put back. Now init refuses with `... is missing but key material
wrapped under it exists ... none is generated: restore <path>` and writes nothing, as the TPM
provider already did. Restore the file from backup (or mount the volume that holds it). Server
start is unchanged: it already refused this key set as incomplete.

With the default `storage.encryption.key_dir_lock` (the key-directory flock), a server started
with an empty key directory against a database that is already in use (it records a DEK epoch
or holds secret versions) is now refused before it writes any key file, with the same `refusing
to generate a new DEK` message `key_dir_lock: database` already gave. Before, it generated
`dek.key`, `kek.salt` and `keyset.manifest.json` there first and was refused only afterwards by
the DEK epoch check, which left a second, unrelated key set in that directory. Point the server
at the deployment's key directory (or restore the key set from backup); there is nothing to
clean up after the new refusal.
