- **INV-ADMIN-restore-archive-mark-keeps-seal-binding** `admin restore` compares an archive with
  the host's witness, and writes the witness after the restore, using the archive's high-water
  mark under the seal list its signature was made under. The manifest's `checkpoint` carries no
  seal fields, so when the archive holds audit seal records (staged `system_metadata`
  `audit_seals`, covered by the manifest signature) the checkpoint is authenticated with the
  archive's checkpoint key against each seal list those records allow and re-encoded under the one
  it verifies with. A checkpoint under the archive's key version that verifies under none of them
  refuses before anything is written, with or without `--allow-rollback`; one under another key
  version keeps the unsealed encoding (orders below any sealed witness) and the restore prints why.
  Why: the manifest dropped the seal count, so a sealed host refused its own post-seal backup and
  `--allow-rollback` recorded a rollback that did not happen (#5200). Guard:
  `TestAdminRestore_SealedHost_PostSealBackupRestores`,
  `TestAdminRestore_PostSealBackup_WritesSealedWitness`,
  `TestAdminRestore_SealedHost_PreSealBackupRefused`,
  `TestAdminRestore_SealedArchive_MismatchedSealDigestRefused`,
  `TestAdminRestore_SealedArchive_ForeignKeyVersionComparedUnsealed`,
  `TestAdminRestore_UnsealedArchive_V1Mark`, `TestAdminRestore_ArchiveWithoutCheckpoint`
  (`server/admin`, SQLite and PostgreSQL legs). A sealed archive whose checkpoint was signed
  before a KEK rotation is refused on a sealed host without `--allow-rollback` (its seal list
  cannot be confirmed under the archive's key):
  `TestAdminRestore_SealedArchive_ForeignKeyVersionComparedUnsealed`.
