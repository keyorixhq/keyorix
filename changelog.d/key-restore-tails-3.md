### Fixed
- **A refused `admin restore` no longer deletes a `dek.lock` it still holds.** A restore refused
  before its journal removed the key-directory lock file it had created and then released it,
  so a key command that had already opened the file could lock the deleted file while another
  locked a new one at the same path, and both ran. The restore now leaves an empty `dek.lock`
  (and the key directory, if it created it), as every other key command does.
