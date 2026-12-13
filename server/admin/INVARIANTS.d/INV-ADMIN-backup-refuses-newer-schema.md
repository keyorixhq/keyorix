- **INV-ADMIN-backup-refuses-newer-schema** `admin backup` refuses, before the archive file is
  created, a database whose recorded `schema_epoch` is above this binary's
  (`storage.RefuseSchemaNewerThanBinary`, on the backup's own read snapshot); a recorded epoch that is
  not a number refuses too. It is stricter than the serve gate on purpose: the ADR-101 floor lets an
  older binary serve a newer schema, but the archive holds only the tables of this binary's model
  registry and is stamped with this binary's epoch, so it would silently lack every table the newer
  schema added and its restore would report success. Why: keys audit F1. Guard:
  `server/admin/backup_schema_epoch_test.go`
  (`TestAdminBackup_DatabaseSchemaNewerThanBinary_RefusedNoArchive`),
  `internal/storage/schema_epoch_newer_test.go` (`TestRefuseSchemaNewerThanBinary`).
