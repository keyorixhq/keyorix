- **INV-BACKUPFMT-staged-reads-stay-in-staging-dir** Every reader of a staged archive entry
  (`loadTable`, `carryLegacyColumn`, and in `server/admin` the KEK-unwrap key-file staging, the
  key-file install, the archive audit head, the seal records, `archiveHasAuditEvent`, the
  rotation protocol marker and `audit repair-row`) resolves the manifest's `TarName` through
  `backupfmt.StagedPath`, which refuses an absolute path, a `..` escape and any backslash, so it
  never opens a file outside the staging directory. Defence in depth behind `ExtractArchive`'s
  own `filepath.IsLocal` refusal of the tar entry (tar-slip, Session P). Why: #5333. Guard:
  `internal/backupfmt/staged_path_test.go`, `loader_tarname_escape_test.go`
  (`TestLoadArchive_RefusesManifestTarNameOutsideStagingDir`: a planted file outside the
  staging dir is not loaded), `server/admin/restore_staged_tarname_escape_test.go`. **Not
  covered**: a new staged reader that joins `TarName` itself; find them with
  `rg 'TarName' server/admin internal/backupfmt`.
